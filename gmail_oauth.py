
import os
import re
import json
import base64
import sqlite3
import logging
import threading
import time

from datetime import datetime, timezone
from email.utils import parseaddr
from email.message import EmailMessage
from html import unescape

from dotenv import load_dotenv
from flask import jsonify, redirect, request
from cryptography.fernet import Fernet, InvalidToken
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google.oauth2 import id_token
from google_auth_oauthlib.flow import Flow
import httplib2
from google_auth_httplib2 import AuthorizedHttp
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError


# ============================================================
# CONFIGURATION
# ============================================================

logger = logging.getLogger("SmartMail.GmailOAuth")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"), override=False)

TOKEN_DB = os.path.join(BASE_DIR, "gmail_oauth_tokens.sqlite3")

GOOGLE_CLIENT_ID = (
    os.getenv("GOOGLE_CLIENT_ID", "").strip()
    or os.getenv("GMAIL_GOOGLE_CLIENT_ID", "").strip()
)
GOOGLE_CLIENT_SECRET = (
    os.getenv("GOOGLE_CLIENT_SECRET", "").strip()
    or os.getenv("GMAIL_GOOGLE_CLIENT_SECRET", "").strip()
)

GOOGLE_REDIRECT_URI = os.getenv(
    "GOOGLE_REDIRECT_URI",
    "https://localhost:5000/api/gmail/oauth/callback",
).strip()

GOOGLE_TOKEN_ENCRYPTION_KEY = os.getenv(
    "GOOGLE_TOKEN_ENCRYPTION_KEY", ""
).strip()

SCOPES = [
    "https://www.googleapis.com/auth/gmail.readonly",
    "https://www.googleapis.com/auth/gmail.modify",
    "https://www.googleapis.com/auth/gmail.send",
    "https://www.googleapis.com/auth/userinfo.email",
    "https://www.googleapis.com/auth/userinfo.profile",
    "openid",
]

DEFAULT_FRONTEND_URL = os.getenv(
    "FRONTEND_URL",
    "https://localhost:5173",
).strip()

GMAIL_INBOX_CACHE_TTL_SECONDS = 60 * 60
GMAIL_QUOTA_COOLDOWN_SECONDS = 300

# Fetch only a small number of new metadata records per refresh.
GMAIL_METADATA_FETCH_LIMIT = 25

# Keep the frontend batch limit compatible with the existing API.
GMAIL_BODY_BATCH_MAX = 200

_GMAIL_FETCH_LOCKS = {}
_GMAIL_FETCH_LOCKS_GUARD = threading.Lock()
_GMAIL_QUOTA_COOLDOWNS = {}
_GMAIL_REFRESH_IN_PROGRESS = set()


def _refresh_gmail_in_background(user_id):
    user_id = str(user_id)

    try:
        with _get_gmail_fetch_lock(user_id):
            _fetch_read_unread_emails_for_user_locked(user_id)
    except Exception:
        logger.exception(
            "Background Gmail inbox refresh failed for user %s.",
            user_id,
        )
    finally:
        with _GMAIL_FETCH_LOCKS_GUARD:
            _GMAIL_REFRESH_IN_PROGRESS.discard(user_id)


def _start_gmail_background_refresh(user_id):
    user_id = str(user_id)

    with _GMAIL_FETCH_LOCKS_GUARD:
        if user_id in _GMAIL_REFRESH_IN_PROGRESS:
            return
        _GMAIL_REFRESH_IN_PROGRESS.add(user_id)

    worker = threading.Thread(
        target=_refresh_gmail_in_background,
        args=(user_id,),
        daemon=True,
        name=f"gmail-refresh-{user_id}",
    )

    try:
        worker.start()
    except Exception:
        with _GMAIL_FETCH_LOCKS_GUARD:
            _GMAIL_REFRESH_IN_PROGRESS.discard(user_id)
        logger.exception("Could not start background Gmail refresh.")



# ============================================================
# PER-USER LOCKS AND QUOTA COOLDOWN
# ============================================================

def _get_gmail_fetch_lock(user_id):
    user_id = str(user_id)

    with _GMAIL_FETCH_LOCKS_GUARD:
        if user_id not in _GMAIL_FETCH_LOCKS:
            _GMAIL_FETCH_LOCKS[user_id] = threading.Lock()

        return _GMAIL_FETCH_LOCKS[user_id]


def _set_gmail_quota_cooldown(user_id):
    with _GMAIL_FETCH_LOCKS_GUARD:
        _GMAIL_QUOTA_COOLDOWNS[str(user_id)] = (
            time.monotonic() + GMAIL_QUOTA_COOLDOWN_SECONDS
        )


def _gmail_quota_cooldown_active(user_id):
    with _GMAIL_FETCH_LOCKS_GUARD:
        expiry = _GMAIL_QUOTA_COOLDOWNS.get(str(user_id))

        if expiry is None:
            return False

        if time.monotonic() >= expiry:
            _GMAIL_QUOTA_COOLDOWNS.pop(str(user_id), None)
            return False

        return True


# ============================================================
# DATABASE AND ENCRYPTION
# ============================================================

def _get_fernet():
    if not GOOGLE_TOKEN_ENCRYPTION_KEY:
        raise RuntimeError(
            "GOOGLE_TOKEN_ENCRYPTION_KEY is missing from .env."
        )

    try:
        return Fernet(GOOGLE_TOKEN_ENCRYPTION_KEY.encode("utf-8"))
    except Exception as exc:
        raise RuntimeError(
            "GOOGLE_TOKEN_ENCRYPTION_KEY is invalid."
        ) from exc


def _connect_db():
    connection = sqlite3.connect(TOKEN_DB, timeout=30)
    connection.row_factory = sqlite3.Row
    return connection


def init_gmail_oauth_db():
    with _connect_db() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS gmail_oauth_tokens (
                user_id TEXT PRIMARY KEY,
                gmail_address TEXT NOT NULL,
                encrypted_token TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS gmail_oauth_pkce (
                state TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                encrypted_verifier TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS gmail_watch_state (
                user_id TEXT PRIMARY KEY,
                gmail_address TEXT NOT NULL UNIQUE,
                history_id TEXT NOT NULL,
                expiration TEXT,
                updated_at TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS gmail_inbox_metadata_cache (
                user_id TEXT NOT NULL,
                message_id TEXT NOT NULL,
                email_json TEXT NOT NULL,
                fetched_at TEXT NOT NULL,
                PRIMARY KEY (user_id, message_id)
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_gmail_inbox_cache_user
            ON gmail_inbox_metadata_cache(user_id)
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS gmail_email_body_cache (
                user_id TEXT NOT NULL,
                message_id TEXT NOT NULL,
                email_json TEXT NOT NULL,
                fetched_at TEXT NOT NULL,
                PRIMARY KEY (user_id, message_id)
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_gmail_body_cache_user
            ON gmail_email_body_cache(user_id)
        """)

        connection.commit()


# ============================================================
# CREDENTIAL STORAGE
# ============================================================

def _save_credentials(user_id, gmail_address, credentials):
    if not user_id:
        raise ValueError("A logged-in user ID is required.")

    encrypted = _get_fernet().encrypt(
        credentials.to_json().encode("utf-8")
    ).decode("utf-8")

    with _connect_db() as connection:
        connection.execute("""
            INSERT INTO gmail_oauth_tokens
                (user_id, gmail_address, encrypted_token, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                gmail_address = excluded.gmail_address,
                encrypted_token = excluded.encrypted_token,
                updated_at = excluded.updated_at
        """, (
            str(user_id),
            gmail_address,
            encrypted,
            datetime.now(timezone.utc).isoformat(),
        ))

        connection.commit()


def _get_saved_gmail_address(user_id):
    with _connect_db() as connection:
        row = connection.execute("""
            SELECT gmail_address
            FROM gmail_oauth_tokens
            WHERE user_id = ?
        """, (str(user_id),)).fetchone()

    return row["gmail_address"] if row else ""


def _load_credentials(user_id):
    if not user_id:
        return None

    with _connect_db() as connection:
        row = connection.execute("""
            SELECT encrypted_token
            FROM gmail_oauth_tokens
            WHERE user_id = ?
        """, (str(user_id),)).fetchone()

    if not row:
        return None

    try:
        decrypted = _get_fernet().decrypt(
            row["encrypted_token"].encode("utf-8")
        ).decode("utf-8")

        credentials = Credentials.from_authorized_user_info(
            json.loads(decrypted),
            SCOPES,
        )

        if credentials.expired and credentials.refresh_token:
            credentials.refresh(Request())

            _save_credentials(
                user_id,
                _get_saved_gmail_address(user_id),
                credentials,
            )

        return credentials if credentials.valid else None

    except (InvalidToken, ValueError, KeyError, json.JSONDecodeError):
        logger.exception("Could not load Gmail credentials.")
        return None

    except Exception:
        logger.exception("Could not refresh Gmail credentials.")
        return None


def _delete_credentials(user_id):
    with _connect_db() as connection:
        connection.execute(
            "DELETE FROM gmail_oauth_tokens WHERE user_id = ?",
            (str(user_id),),
        )
        connection.commit()


# ============================================================
# INBOX METADATA CACHE
# ============================================================

def _load_inbox_cache(user_id):
    with _connect_db() as connection:
        rows = connection.execute("""
            SELECT message_id, email_json, fetched_at
            FROM gmail_inbox_metadata_cache
            WHERE user_id = ?
        """, (str(user_id),)).fetchall()

    cached = {}

    for row in rows:
        try:
            email_data = json.loads(row["email_json"])
            fetched_at = datetime.fromisoformat(row["fetched_at"])

            if fetched_at.tzinfo is None:
                fetched_at = fetched_at.replace(tzinfo=timezone.utc)

            cached[row["message_id"]] = {
                "email": email_data,
                "fetched_at": fetched_at,
            }

        except (ValueError, TypeError, json.JSONDecodeError):
            logger.warning(
                "Ignoring invalid inbox cache entry for message %s.",
                row["message_id"],
            )

    return cached


def _save_inbox_cache_item(user_id, message_id, email_data):
    fetched_at = datetime.now(timezone.utc).isoformat()

    with _connect_db() as connection:
        connection.execute("""
            INSERT INTO gmail_inbox_metadata_cache
                (user_id, message_id, email_json, fetched_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(user_id, message_id) DO UPDATE SET
                email_json = excluded.email_json,
                fetched_at = excluded.fetched_at
        """, (
            str(user_id),
            str(message_id),
            json.dumps(email_data),
            fetched_at,
        ))

        connection.commit()


def _save_inbox_cache_items(user_id, email_items):
    if not email_items:
        return

    fetched_at = datetime.now(timezone.utc).isoformat()

    rows = [
        (
            str(user_id),
            str(message_id),
            json.dumps(email_data),
            fetched_at,
        )
        for message_id, email_data in email_items
    ]

    with _connect_db() as connection:
        connection.executemany("""
            INSERT INTO gmail_inbox_metadata_cache
                (user_id, message_id, email_json, fetched_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(user_id, message_id) DO UPDATE SET
                email_json = excluded.email_json,
                fetched_at = excluded.fetched_at
        """, rows)

        connection.commit()


def _delete_old_inbox_cache_items(user_id, current_message_ids):
    ids = [str(item) for item in current_message_ids]

    with _connect_db() as connection:
        if not ids:
            connection.execute("""
                DELETE FROM gmail_inbox_metadata_cache
                WHERE user_id = ?
            """, (str(user_id),))
        else:
            connection.execute("""
                CREATE TEMP TABLE IF NOT EXISTS current_gmail_ids (
                    message_id TEXT PRIMARY KEY
                )
            """)

            connection.execute("DELETE FROM current_gmail_ids")

            connection.executemany("""
                INSERT OR IGNORE INTO current_gmail_ids (message_id)
                VALUES (?)
            """, [(item,) for item in ids])

            connection.execute("""
                DELETE FROM gmail_inbox_metadata_cache
                WHERE user_id = ?
                AND message_id NOT IN (
                    SELECT message_id FROM current_gmail_ids
                )
            """, (str(user_id),))

        connection.commit()


# ============================================================
# ENCRYPTED BODY CACHE
# ============================================================

def _has_email_body(email_data):
    if not isinstance(email_data, dict):
        return False

    return bool(
        str(email_data.get("bodyText") or "").strip()
        or str(email_data.get("bodyHtml") or "").strip()
    )


def _load_email_body_cache(user_id, email_ids):
    if not email_ids:
        return {}

    placeholders = ",".join("?" for _ in email_ids)

    with _connect_db() as connection:
        rows = connection.execute(
            f"""
            SELECT message_id, email_json
            FROM gmail_email_body_cache
            WHERE user_id = ?
            AND message_id IN ({placeholders})
            """,
            [str(user_id), *[str(item) for item in email_ids]],
        ).fetchall()

    cached = {}
    cipher = _get_fernet()

    for row in rows:
        try:
            decrypted = cipher.decrypt(
                row["email_json"].encode("utf-8")
            ).decode("utf-8")

            email_data = json.loads(decrypted)

            # Do not use cached empty-body records.
            if _has_email_body(email_data):
                cached[row["message_id"]] = email_data

        except (InvalidToken, ValueError, TypeError, json.JSONDecodeError):
            logger.warning(
                "Ignoring invalid body cache entry for message %s.",
                row["message_id"],
            )

    return cached


def _save_email_body_cache_item(user_id, message_id, email_data):
    # Never cache an unavailable or empty message body.
    if not _has_email_body(email_data):
        return False

    encrypted = _get_fernet().encrypt(
        json.dumps(email_data).encode("utf-8")
    ).decode("utf-8")

    fetched_at = datetime.now(timezone.utc).isoformat()

    with _connect_db() as connection:
        connection.execute("""
            INSERT INTO gmail_email_body_cache
                (user_id, message_id, email_json, fetched_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(user_id, message_id) DO UPDATE SET
                email_json = excluded.email_json,
                fetched_at = excluded.fetched_at
        """, (
            str(user_id),
            str(message_id),
            encrypted,
            fetched_at,
        ))

        connection.commit()

    return True


# ============================================================
# GMAIL ERROR HELPERS
# ============================================================

def _is_gmail_quota_error(exc):
    status = getattr(getattr(exc, "resp", None), "status", None)
    error_text = str(exc).lower()

    if status == 429:
        return True

    if status == 403 and any(reason in error_text for reason in (
        "ratelimitexceeded",
        "userratelimitexceeded",
        "quotaexceeded",
        "dailylimitexceeded",
        "rate limit",
        "quota",
    )):
        return True

    return any(reason in error_text for reason in (
        "ratelimitexceeded",
        "userratelimitexceeded",
        "quotaexceeded",
    ))


def _cached_emails_recent_first(cached):
    items = list(cached.values())

    items.sort(
        key=lambda item: (
            str(item.get("email", {}).get("time", "")),
            item.get("fetched_at"),
        ),
        reverse=True,
    )

    return [item["email"] for item in items]


# ============================================================
# PKCE STORAGE
# ============================================================

def _save_pkce_verifier(state, user_id, verifier):
    if not state or not user_id or not verifier:
        raise ValueError("Missing OAuth PKCE information.")

    encrypted = _get_fernet().encrypt(
        verifier.encode("utf-8")
    ).decode("utf-8")

    with _connect_db() as connection:
        connection.execute("""
            INSERT OR REPLACE INTO gmail_oauth_pkce
                (state, user_id, encrypted_verifier, created_at)
            VALUES (?, ?, ?, ?)
        """, (
            state,
            str(user_id),
            encrypted,
            datetime.now(timezone.utc).isoformat(),
        ))

        connection.commit()


def _load_pkce_verifier(state, user_id):
    if not state or not user_id:
        return None

    with _connect_db() as connection:
        row = connection.execute("""
            SELECT encrypted_verifier
            FROM gmail_oauth_pkce
            WHERE state = ? AND user_id = ?
        """, (state, str(user_id))).fetchone()

    if not row:
        return None

    try:
        return _get_fernet().decrypt(
            row["encrypted_verifier"].encode("utf-8")
        ).decode("utf-8")

    except (InvalidToken, ValueError):
        logger.exception("Could not decrypt OAuth PKCE verifier.")
        return None


def _delete_pkce_verifier(state, user_id):
    if not state or not user_id:
        return

    with _connect_db() as connection:
        connection.execute("""
            DELETE FROM gmail_oauth_pkce
            WHERE state = ? AND user_id = ?
        """, (state, str(user_id)))

        connection.commit()


# ============================================================
# GOOGLE OAUTH
# ============================================================

def _get_state_serializer(app):
    if not app.secret_key:
        raise RuntimeError("Flask SECRET_KEY is not configured.")

    return URLSafeTimedSerializer(
        app.secret_key,
        salt="phishsense-gmail-oauth",
    )


def _create_google_flow(state=None, code_verifier=None):
    if not GOOGLE_CLIENT_ID or not GOOGLE_CLIENT_SECRET:
        raise RuntimeError(
            "Google OAuth client ID or client secret is missing."
        )

    client_config = {
        "web": {
            "client_id": GOOGLE_CLIENT_ID,
            "client_secret": GOOGLE_CLIENT_SECRET,
            "auth_uri": "https://accounts.google.com/o/oauth2/auth",
            "token_uri": "https://oauth2.googleapis.com/token",
            "redirect_uris": [GOOGLE_REDIRECT_URI],
        }
    }

    flow = Flow.from_client_config(
        client_config,
        scopes=SCOPES,
        state=state,
        code_verifier=code_verifier,
        autogenerate_code_verifier=(code_verifier is None),
    )

    flow.redirect_uri = GOOGLE_REDIRECT_URI
    return flow


def _frontend_redirect(message):
    return redirect(DEFAULT_FRONTEND_URL + "/?gmail=" + message)


# ============================================================
# GMAIL SERVICE AND STATUS
# ============================================================

def get_gmail_service(user_id):
    credentials = _load_credentials(user_id)

    if not credentials:
        return None

    try:
        return build(
            "gmail",
            "v1",
            credentials=credentials,
            cache_discovery=False,
        )
    except Exception:
        logger.exception("Could not create Gmail service.")
        return None


def get_gmail_status(user_id):
    if not user_id:
        return {
            "connected": False,
            "gmail_address": None,
            "reauthorization_required": False,
        }

    saved_address = _get_saved_gmail_address(user_id)
    if not saved_address:
        return {
            "connected": False,
            "gmail_address": None,
            "reauthorization_required": False,
        }

    credentials = _load_credentials(user_id)
    if not credentials:
        return {
            "connected": False,
            "gmail_address": saved_address,
            "reauthorization_required": True,
        }

    return {
        "connected": True,
        "gmail_address": saved_address,
        "reauthorization_required": False,
    }


def start_gmail_watch(user_id):
    """Start an independent Gmail push watch for one connected user."""
    topic_name = os.getenv("GMAIL_PUBSUB_TOPIC", "").strip()
    if not topic_name:
        logger.warning("GMAIL_PUBSUB_TOPIC is not configured.")
        return False

    gmail_address = _get_saved_gmail_address(user_id)
    if not gmail_address:
        logger.warning("No saved Gmail address for user %s.", user_id)
        return False

    service = get_gmail_service(user_id)
    response = service.users().watch(
        userId="me",
        body={
            "topicName": topic_name,
            "labelIds": ["INBOX"],
            "labelFilterBehavior": "INCLUDE",
        },
    ).execute()

    history_id = str(response["historyId"])
    expiration = response.get("expiration")
    expiration_text = (
        datetime.fromtimestamp(
            int(expiration) / 1000, timezone.utc
        ).isoformat()
        if expiration else None
    )

    with _connect_db() as connection:
        connection.execute(
            """
            INSERT INTO gmail_watch_state
                (user_id, gmail_address, history_id, expiration, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                gmail_address = excluded.gmail_address,
                history_id = excluded.history_id,
                expiration = excluded.expiration,
                updated_at = excluded.updated_at
            """,
            (
                str(user_id),
                gmail_address.lower(),
                history_id,
                expiration_text,
                datetime.now(timezone.utc).isoformat(),
            ),
        )
        connection.commit()

    logger.info("Gmail Watch started for application user %s.", user_id)
    return True


def disconnect_gmail(user_id):
    _delete_credentials(user_id)

    with _GMAIL_FETCH_LOCKS_GUARD:
        _GMAIL_QUOTA_COOLDOWNS.pop(str(user_id), None)

    return {"success": True}


# ============================================================
# EMAIL DECODING
# ============================================================

def _decode_base64(data):
    if not data:
        return ""

    try:
        return base64.urlsafe_b64decode(
            data + "=" * (-len(data) % 4)
        ).decode("utf-8", errors="replace")
    except Exception:
        return ""


def _get_header(headers, name):
    for header in headers or []:
        if header.get("name", "").lower() == name.lower():
            return header.get("value", "")

    return ""


def _extract_message_parts(payload):
    text_parts = []
    html_parts = []

    def walk(part):
        mime_type = part.get("mimeType", "").lower()
        body_data = (part.get("body") or {}).get("data")

        if body_data:
            decoded = _decode_base64(body_data)

            if mime_type == "text/plain":
                text_parts.append(decoded)
            elif mime_type == "text/html":
                html_parts.append(decoded)

        for child in part.get("parts", []) or []:
            walk(child)

    walk(payload or {})

    body_html = "\n".join(html_parts)
    body_text = "\n".join(text_parts)

    if not body_text and body_html:
        body_text = re.sub(
            r"<[^>]+>",
            " ",
            body_html,
        )
        body_text = unescape(body_text)
        body_text = re.sub(r"\s+", " ", body_text).strip()

    return body_text, body_html


def _format_email(message, include_body=False):
    payload = message.get("payload") or {}
    headers = payload.get("headers", [])

    sender_raw = _get_header(headers, "From")
    sender_name, sender_address = parseaddr(sender_raw)

    subject = _get_header(headers, "Subject") or "(No subject)"
    date_value = _get_header(headers, "Date")

    internal_date = message.get("internalDate")

    if internal_date:
        try:
            timestamp = int(internal_date) / 1000

            date_value = datetime.fromtimestamp(
                timestamp,
                tz=timezone.utc,
            ).astimezone().isoformat()

        except (ValueError, TypeError, OSError):
            pass

    labels = message.get("labelIds") or []
    unread = "UNREAD" in labels

    result = {
        "id": message.get("id", ""),
        "sender": sender_name or sender_address or sender_raw,
        "address": sender_address or sender_raw,
        "subject": subject,
        "preview": message.get("snippet", ""),
        "time": date_value,
        "unread": unread,
        "readStatus": "Unread" if unread else "Read",
        "threadId": message.get("threadId", ""),
    }

    if include_body:
        body_text, body_html = _extract_message_parts(payload)
        result["bodyText"] = body_text
        result["bodyHtml"] = body_html

        allowed_headers = {"list-id", "list-unsubscribe", "precedence", "feedback-id", "x-campaign", "x-campaign-id", "x-mailchimp-id", "x-mailgun-tag", "x-sg-id", "x-ses-message-tags"}
        selected_headers = {}
        for header in headers or []:
            name = str(header.get("name") or "").strip().casefold()
            if name in allowed_headers or name.startswith(("x-campaign-", "x-mc-", "x-mailchimp-", "x-mailgun-")):
                value = str(header.get("value") or "").strip()
                if value:
                    selected_headers[name] = value[:2048]
        result["headers"] = selected_headers

    return result


# ============================================================
# INTERNAL INBOX FETCH
# ============================================================

def _fetch_read_unread_emails_for_user_locked(user_id):
    user_id = str(user_id)
    cached = _load_inbox_cache(user_id)

    if _gmail_quota_cooldown_active(user_id):
        logger.warning(
            "Gmail cooldown active for user %s. Returning cached inbox.",
            user_id,
        )
        return _cached_emails_recent_first(cached)

    service = get_gmail_service(user_id)

    if not service:
        if cached:
            return _cached_emails_recent_first(cached)

        raise RuntimeError(
            "Gmail is not connected or the connection has expired. "
            "Please connect Gmail again."
        )

    inbox_ids = []
    page_token = None

    try:
        while True:
            response = service.users().messages().list(
                userId="me",
                labelIds=["INBOX"],
                maxResults=500,
                pageToken=page_token,
            ).execute()

            inbox_ids.extend(
                item["id"]
                for item in response.get("messages", [])
                if item.get("id")
            )

            page_token = response.get("nextPageToken")

            if not page_token:
                break

    except HttpError as exc:
        if _is_gmail_quota_error(exc):
            _set_gmail_quota_cooldown(user_id)
            return _cached_emails_recent_first(cached)

        if cached:
            logger.exception(
                "Inbox listing failed; returning cached inbox."
            )
            return _cached_emails_recent_first(cached)

        raise

    _delete_old_inbox_cache_items(user_id, inbox_ids)

    now = datetime.now(timezone.utc)
    emails_by_id = {}
    stale_ids = []

    for message_id in inbox_ids:
        message_id = str(message_id)
        cached_item = cached.get(message_id)

        if cached_item:
            age = (now - cached_item["fetched_at"]).total_seconds()

            if age < GMAIL_INBOX_CACHE_TTL_SECONDS:
                emails_by_id[message_id] = cached_item["email"]
                continue

        stale_ids.append(message_id)

    # Only fetch a limited number of missing/stale metadata records
    # per refresh. Gmail returns message IDs newest first.
    ids_to_fetch = stale_ids[:GMAIL_METADATA_FETCH_LIMIT]

    logger.info(
        "Inbox user %s: %s total IDs, %s fresh cached, "
        "%s stale, fetching %s this refresh.",
        user_id,
        len(inbox_ids),
        len(emails_by_id),
        len(stale_ids),
        len(ids_to_fetch),
    )

    for message_id in ids_to_fetch:
        try:
            message = service.users().messages().get(
                userId="me",
                id=message_id,
                format="metadata",
                metadataHeaders=["From", "Subject", "Date"],
            ).execute()

            email_data = _format_email(message)

            emails_by_id[message_id] = email_data
            _save_inbox_cache_item(
                user_id,
                message_id,
                email_data,
            )

        except HttpError as exc:
            if _is_gmail_quota_error(exc):
                logger.warning(
                    "Gmail quota reached for user %s. "
                    "Stopping metadata retrieval.",
                    user_id,
                )
                _set_gmail_quota_cooldown(user_id)
                break

            logger.exception(
                "Metadata fetch failed for message %s.",
                message_id,
            )

        except Exception:
            logger.exception(
                "Unexpected metadata error for message %s.",
                message_id,
            )

    # Include all older cached records even when they were not refreshed.
    for message_id in inbox_ids:
        message_id = str(message_id)

        if message_id not in emails_by_id and message_id in cached:
            emails_by_id[message_id] = cached[message_id]["email"]

    ordered_emails = [
        emails_by_id[str(message_id)]
        for message_id in inbox_ids
        if str(message_id) in emails_by_id
    ]

    logger.info(
        "Returning %s of %s inbox messages for user %s.",
        len(ordered_emails),
        len(inbox_ids),
        user_id,
    )

    return ordered_emails


# ============================================================
# PUBLIC INBOX FETCH
# ============================================================

def fetch_read_unread_emails_for_user(user_id):
    if user_id is None or str(user_id).strip() == "":
        raise ValueError("A valid application user ID is required.")

    user_id = str(user_id).strip()

    # Return this user's cached inbox immediately.
    cached = _load_inbox_cache(user_id)

    if cached:
        if not _gmail_quota_cooldown_active(user_id):
            _start_gmail_background_refresh(user_id)

        return _cached_emails_recent_first(cached)

    # First-time users still need an initial synchronous Gmail fetch.
    with _get_gmail_fetch_lock(user_id):
        try:
            return _fetch_read_unread_emails_for_user_locked(user_id)

        except HttpError as exc:
            if _is_gmail_quota_error(exc):
                _set_gmail_quota_cooldown(user_id)
                cached = _load_inbox_cache(user_id)

                if cached:
                    return _cached_emails_recent_first(cached)

            raise


# ============================================================
# FETCH ONE EMAIL BODY
# ============================================================

def fetch_email_content_for_user(user_id, email_id):
    if not user_id:
        raise ValueError("A valid application user ID is required.")

    if not email_id:
        raise ValueError("A valid Gmail message ID is required.")

    user_id = str(user_id).strip()
    email_id = str(email_id).strip()

    cached = _load_email_body_cache(user_id, [email_id])

    if email_id in cached:
        return cached[email_id]

    if _gmail_quota_cooldown_active(user_id):
        raise RuntimeError(
            "Gmail quota cooldown is active. This email body "
            "has not been cached yet."
        )

    service = get_gmail_service(user_id)

    if not service:
        raise RuntimeError("Gmail is not connected.")

    try:
        message = service.users().messages().get(
            userId="me",
            id=email_id,
            format="full",
        ).execute()

        formatted = _format_email(message, include_body=True)

        if not _has_email_body(formatted):
            raise RuntimeError(
                "Gmail returned no readable body for this email."
            )

        _save_email_body_cache_item(
            user_id,
            email_id,
            formatted,
        )

        return formatted

    except HttpError as exc:
        if _is_gmail_quota_error(exc):
            _set_gmail_quota_cooldown(user_id)
        raise


# ============================================================
# FETCH MULTIPLE EMAIL BODIES
# ============================================================

def fetch_email_bodies_for_user(user_id, email_ids):
    if user_id is None or str(user_id).strip() == "":
        raise ValueError("A valid application user ID is required.")

    user_id = str(user_id).strip()

    if not isinstance(email_ids, (list, tuple)):
        raise ValueError("Email IDs must be provided as a list.")

    cleaned_ids = list(dict.fromkeys(
        str(email_id).strip()
        for email_id in email_ids
        if email_id is not None and str(email_id).strip()
    ))

    if not cleaned_ids:
        return {}

    if len(cleaned_ids) > GMAIL_BODY_BATCH_MAX:
        raise ValueError(
            f"Too many email IDs. Maximum is {GMAIL_BODY_BATCH_MAX}."
        )

    # Return cached bodies first, including during quota cooldown.
    results = _load_email_body_cache(user_id, cleaned_ids)

    missing_ids = [
        email_id
        for email_id in cleaned_ids
        if email_id not in results
    ]

    if not missing_ids:
        return results

    if _gmail_quota_cooldown_active(user_id):
        logger.warning(
            "Body fetch cooldown for user %s. "
            "%s cached bodies returned; %s remain unavailable.",
            user_id,
            len(results),
            len(missing_ids),
        )
        return results

    service = get_gmail_service(user_id)

    if not service:
        if results:
            return results
        raise RuntimeError("Gmail is not connected.")

    # Controlled Gmail batch retrieval; keep requests bounded and user-scoped.
    quota_reached = False
    batch_size = 20

    def _handle_body_response(request_id, response, exception):
        nonlocal quota_reached

        if exception is not None:
            if isinstance(exception, HttpError) and _is_gmail_quota_error(exception):
                quota_reached = True
                _set_gmail_quota_cooldown(user_id)
            else:
                logger.warning("Body fetch failed for %s: %s", request_id, exception)
            return

        try:
            formatted = _format_email(response, include_body=True)
            if not _has_email_body(formatted):
                return
            results[request_id] = formatted
            _save_email_body_cache_item(user_id, request_id, formatted)
        except Exception:
            logger.exception("Could not process email body %s.", request_id)

    for offset in range(0, len(missing_ids), batch_size):
        if quota_reached or _gmail_quota_cooldown_active(user_id):
            break

        batch_ids = missing_ids[offset:offset + batch_size]
        batch_request = service.new_batch_http_request(callback=_handle_body_response)
        for email_id in batch_ids:
            request = service.users().messages().get(
                userId="me",
                id=email_id,
                format="full",
            )
            batch_request.add(request, request_id=email_id)

        try:
            batch_request.execute()
        except Exception as exc:
            if isinstance(exc, HttpError) and _is_gmail_quota_error(exc):
                _set_gmail_quota_cooldown(user_id)
                break
            logger.exception("Gmail body batch failed for user %s.", user_id)

    logger.info(
        "Body fetch user %s: %s usable bodies from %s requested IDs.",
        user_id,
        len(results),
        len(cleaned_ids),
    )

    return results


# ============================================================
# SEND EMAIL
# ============================================================

class GmailConnectionMissingError(RuntimeError):
    """The application user has no connected Gmail account."""


class GmailReauthorizationRequiredError(RuntimeError):
    """The saved Gmail connection can no longer authorize API requests."""


def send_gmail_message_for_user(
    user_id,
    to,
    subject,
    body,
    cc=None,
    bcc=None,
):
    if not user_id:
        raise ValueError("A valid application user ID is required.")

    if not to:
        raise ValueError("A recipient email address is required.")

    saved_address = _get_saved_gmail_address(user_id)
    if not saved_address:
        raise GmailConnectionMissingError("Gmail is not connected.")

    service = get_gmail_service(user_id)
    if not service:
        raise GmailReauthorizationRequiredError(
            "Gmail authorization is unavailable or expired. Reconnect Gmail."
        )

    message = EmailMessage()
    message["To"] = to
    message["Subject"] = subject or ""

    if cc:
        message["Cc"] = cc

    if bcc:
        message["Bcc"] = bcc

    message.set_content(body or "")
    encoded_message = base64.urlsafe_b64encode(
        message.as_bytes()
    ).decode("utf-8")

    try:
        return service.users().messages().send(
            userId="me",
            body={"raw": encoded_message},
        ).execute()
    except HttpError as exc:
        if getattr(getattr(exc, "resp", None), "status", None) == 401:
            raise GmailReauthorizationRequiredError(
                "Gmail authorization expired. Reconnect Gmail."
            ) from exc
        raise


# ============================================================
# FLASK ROUTES
# ============================================================



def _handle_gmail_pubsub_notification(notification):
    data = notification.get("message", {}).get("data")
    if not data:
        return

    payload = json.loads(base64.b64decode(data).decode("utf-8"))
    gmail_address = str(payload.get("emailAddress") or "").strip().lower()
    notified_history_id = str(payload.get("historyId") or "").strip()

    if not gmail_address or not notified_history_id:
        return

    with _connect_db() as connection:
        row = connection.execute(
            """
            SELECT user_id, history_id
            FROM gmail_watch_state
            WHERE lower(gmail_address) = ?
            """,
            (gmail_address,),
        ).fetchone()

    if not row:
        logger.warning("Pub/Sub notification for an unregistered Gmail account.")
        return

    user_id = str(row["user_id"])
    service = get_gmail_service(user_id)
    if not service:
        raise RuntimeError("Gmail credentials unavailable for notification.")

    with _get_gmail_fetch_lock(user_id):
        response = service.users().history().list(
            userId="me",
            startHistoryId=str(row["history_id"]),
            historyTypes=["messageAdded"],
        ).execute()

        new_ids = set()
        for item in response.get("history", []):
            for added in item.get("messagesAdded", []):
                message = added.get("message", {})
                labels = message.get("labelIds", [])
                if message.get("id") and "INBOX" in labels:
                    new_ids.add(str(message["id"]))

        for message_id in new_ids:
            message = service.users().messages().get(
                userId="me",
                id=message_id,
                format="metadata",
                metadataHeaders=["From", "Subject", "Date"],
            ).execute()

            email_data = _format_email(message)
            _save_inbox_cache_item(user_id, message_id, email_data)

        latest_history_id = str(
            response.get("historyId") or notified_history_id
        )

        with _connect_db() as connection:
            connection.execute(
                """
                UPDATE gmail_watch_state
                SET history_id = ?, updated_at = ?
                WHERE user_id = ?
                """,
                (
                    latest_history_id,
                    datetime.now(timezone.utc).isoformat(),
                    user_id,
                ),
            )
            connection.commit()

        logger.info(
            "Gmail push processed for user %s: %s new inbox messages.",
            user_id,
            len(new_ids),
        )


def register_gmail_oauth_routes(app, get_user_id):
    init_gmail_oauth_db()

    @app.route("/api/gmail/pubsub", methods=["POST"])
    def gmail_pubsub_push():
        audience = os.getenv("GMAIL_PUBSUB_AUDIENCE", "").strip()
        allowed_email = os.getenv("GMAIL_PUBSUB_PUSH_SERVICE_ACCOUNT", "").strip()

        if not audience or not allowed_email:
            return jsonify({"error": "Push authentication is not configured."}), 503

        authorization = request.headers.get("Authorization", "")
        if not authorization.startswith("Bearer "):
            logger.warning("Gmail Pub/Sub auth failed: Bearer token missing.")
            return jsonify({"error": "Unauthorized"}), 401
        try:
            claims = id_token.verify_oauth2_token(
                authorization.split(" ", 1)[1],
                Request(),
                audience=audience,
            )
            if (
                claims.get("email") != allowed_email
                or claims.get("email_verified") is not True
            ):
                logger.warning("Gmail Pub/Sub identity mismatch: token_email=%s, configured_email=%s", claims.get("email"), allowed_email)
                return jsonify({"error": "Unauthorized"}), 401
            notification = request.get_json(silent=True) or {}
            _handle_gmail_pubsub_notification(notification)
            return jsonify({"success": True}), 200

        except Exception:
            logger.exception("Gmail Pub/Sub notification processing failed.")
            return jsonify({"error": "Notification processing failed."}), 500


    @app.route("/api/gmail/oauth/start", methods=["GET"])
    def gmail_oauth_start():
        user_id = get_user_id()

        if not user_id:
            return jsonify({
                "success": False,
                "error": "Please log in before connecting Gmail.",
            }), 401

        try:
            state = _get_state_serializer(app).dumps({
                "user_id": str(user_id),
                "nonce": os.urandom(16).hex(),
            })

            flow = _create_google_flow(state=state)

            authorization_url, _ = flow.authorization_url(
                access_type="offline",
                include_granted_scopes="true",
                prompt="consent",
                code_challenge_method="S256",
            )

            if not flow.code_verifier:
                raise RuntimeError(
                    "Google OAuth did not generate a PKCE verifier."
                )

            _save_pkce_verifier(
                state,
                user_id,
                flow.code_verifier,
            )

            return redirect(authorization_url)

        except Exception:
            logger.exception("Could not start Gmail OAuth.")

            return jsonify({
                "success": False,
                "error": "Could not start Gmail connection.",
            }), 500

    @app.route("/api/gmail/oauth/callback", methods=["GET"])
    def gmail_oauth_callback():
        state = request.args.get("state", "")
        validated_state = None
        user_id = None

        try:
            if not state:
                return _frontend_redirect("error")

            state_data = _get_state_serializer(app).loads(
                state,
                max_age=600,
            )

            user_id = state_data.get("user_id")
            current_user_id = get_user_id()

            if (
                not user_id
                or not current_user_id
                or str(current_user_id) != str(user_id)
            ):
                logger.warning(
                    "Gmail OAuth callback user did not match session."
                )
                return _frontend_redirect("error")

            validated_state = state

            if request.args.get("error"):
                logger.warning(
                    "Google OAuth returned an error: %s",
                    request.args.get("error"),
                )
                return _frontend_redirect("error")

            code_verifier = _load_pkce_verifier(
                state,
                user_id,
            )

            if not code_verifier:
                raise RuntimeError(
                    "The Gmail OAuth PKCE verifier is missing or expired. "
                    "Please start the connection again."
                )

            flow = _create_google_flow(
                state=state,
                code_verifier=code_verifier,
            )

            flow.fetch_token(
                authorization_response=request.url
            )

            credentials = flow.credentials

            ca_bundle = (
                os.getenv("REQUESTS_CA_BUNDLE", "").strip()
                or os.getenv("SSL_CERT_FILE", "").strip()
            )
            if ca_bundle and not os.path.isfile(ca_bundle):
                raise RuntimeError("Configured HTTPS CA bundle is unavailable.")

            gmail_http = httplib2.Http(ca_certs=ca_bundle or None)
            authorized_http = AuthorizedHttp(credentials, http=gmail_http)
            service = build(
                "gmail",
                "v1",
                http=authorized_http,
                cache_discovery=False,
            )

            profile = service.users().getProfile(
                userId="me"
            ).execute()

            gmail_address = profile.get("emailAddress", "")

            if not gmail_address:
                raise RuntimeError(
                    "Google did not return a Gmail email address."
                )

            _save_credentials(
                user_id,
                gmail_address,
                credentials,
            )

            try:
                start_gmail_watch(user_id)
            except Exception:
                logger.exception(
                    "Could not start Gmail Watch for user %s.", user_id
                )

            logger.info(
                "Gmail connected for application user %s.",
                user_id,
            )

            return _frontend_redirect("connected")

        except (BadSignature, SignatureExpired):
            logger.warning("Gmail OAuth state validation failed.")
            return _frontend_redirect("error")

        except Exception:
            logger.exception("Gmail OAuth callback failed.")
            return _frontend_redirect("error")

        finally:
            if validated_state and user_id:
                try:
                    _delete_pkce_verifier(
                        validated_state,
                        user_id,
                    )
                except Exception:
                    logger.exception(
                        "Could not clean up Gmail OAuth PKCE verifier."
                    )

    @app.route("/api/gmail/status", methods=["GET"])
    def gmail_oauth_status():
        user_id = get_user_id()

        if not user_id:
            return jsonify({
                "connected": False,
                "gmail_address": None,
            }), 401

        try:
            return jsonify(get_gmail_status(user_id))

        except Exception:
            logger.exception("Could not get Gmail status.")

            return jsonify({
                "connected": False,
                "gmail_address": None,
            }), 500

    @app.route("/api/gmail/disconnect", methods=["POST"])
    def gmail_oauth_disconnect():
        user_id = get_user_id()

        if not user_id:
            return jsonify({
                "success": False,
                "error": "Please log in first.",
            }), 401

        try:
            return jsonify(disconnect_gmail(user_id))

        except Exception:
            logger.exception("Could not disconnect Gmail.")

            return jsonify({
                "success": False,
                "error": "Could not disconnect Gmail.",
            }), 500

    @app.route("/api/gmail/labels/restore-preview", methods=["GET"])
    def gmail_restore_labels_preview():
        user_id = get_user_id()

        if not user_id:
            return jsonify({"error": "Please log in first."}), 401

        keep_phishing_ids = {
            "1a28f1d4a5f84209",
            "1a23248d42204bb7",
            "1a1d84ad615e9e41",
            "1a18d813bfa4daa7",
            "1a1d847d585cf8ab",
            "1a18dafb60773a1a",
            "1a18d7fa0087f8b5",
            "1a168ed682d6eeab",
            "1a15e3c07f1d547c",
            "1a15ca1fe4bda76b",
        }

        try:
            service = get_gmail_service(user_id)

            if not service:
                return jsonify({"error": "Gmail is not connected."}), 401

            inbox_ids = set()
            page_token = None

            while True:
                result = service.users().messages().list(
                    userId="me",
                    labelIds=["INBOX"],
                    maxResults=500,
                    pageToken=page_token,
                ).execute()

                for message in result.get("messages", []):
                    inbox_ids.add(message["id"])

                page_token = result.get("nextPageToken")
                if not page_token:
                    break

            missing_ids = sorted(keep_phishing_ids - inbox_ids)

            return jsonify({
                "preview_only": True,
                "gmail_inbox_total": len(inbox_ids),
                "phishing_count": len(keep_phishing_ids & inbox_ids),
                "safe_count": len(inbox_ids - keep_phishing_ids),
                "missing_phishing_ids": missing_ids,
                "all_selected_emails_found": not missing_ids,
                "labels_changed": False,
            })

        except Exception:
            logger.exception("Gmail label preview failed.")
            return jsonify({
                "error": "Could not preview Gmail labels."
            }), 500


