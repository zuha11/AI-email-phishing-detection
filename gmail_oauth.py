
import os
import re
import json
import base64
import sqlite3
import logging
import threading
import time

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from email.utils import parseaddr
from html import unescape
from email.message import EmailMessage

from dotenv import load_dotenv
from flask import jsonify, redirect, request
from cryptography.fernet import Fernet, InvalidToken
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import Flow
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError


# ============================================================
# CONFIGURATION
# ============================================================

logger = logging.getLogger("SmartMail.GmailOAuth")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

load_dotenv(os.path.join(BASE_DIR, ".env"), override=False)

TOKEN_DB = os.path.join(BASE_DIR, "gmail_oauth_tokens.sqlite3")

GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID", "").strip()
GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET", "").strip()

GOOGLE_REDIRECT_URI = os.getenv(
    "GOOGLE_REDIRECT_URI",
    "https://localhost:5000/api/gmail/oauth/callback",
).strip()

GOOGLE_TOKEN_ENCRYPTION_KEY = os.getenv(
    "GOOGLE_TOKEN_ENCRYPTION_KEY", ""
).strip()

SCOPES = [
    "https://www.googleapis.com/auth/gmail.readonly",
    "https://www.googleapis.com/auth/gmail.send",
    "https://www.googleapis.com/auth/userinfo.email",
    "https://www.googleapis.com/auth/userinfo.profile",
    "openid",
]

ALLOWED_FRONTEND_ORIGINS = {
    "https://localhost:5173",
    "https://localhost:5175",
}

DEFAULT_FRONTEND_URL = "https://localhost:5173"

GMAIL_INBOX_CACHE_TTL_SECONDS = 60 * 60

GMAIL_METADATA_FETCH_WORKERS = 3

GMAIL_QUOTA_COOLDOWN_SECONDS = 60

_GMAIL_FETCH_LOCKS = {}
_GMAIL_FETCH_LOCKS_GUARD = threading.Lock()
_GMAIL_QUOTA_COOLDOWNS = {}


# ============================================================
# PER-USER FETCH LOCKS AND COOLDOWN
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
            CREATE TABLE IF NOT EXISTS gmail_inbox_metadata_cache (
                user_id TEXT NOT NULL,
                message_id TEXT NOT NULL,
                email_json TEXT NOT NULL,
                fetched_at TEXT NOT NULL,
                PRIMARY KEY (user_id, message_id)
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_gmail_inbox_cache_user
            ON gmail_inbox_metadata_cache(user_id)
        """)

        connection.commit()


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
# INBOX CACHE HELPERS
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
                fetched_at = fetched_at.replace(
                    tzinfo=timezone.utc
                )

            cached[row["message_id"]] = {
                "email": email_data,
                "fetched_at": fetched_at,
            }

        except (ValueError, TypeError, json.JSONDecodeError):
            logger.warning(
                "Ignoring invalid Gmail cache entry for user %s, message %s.",
                user_id,
                row["message_id"],
            )

    return cached


def _save_inbox_cache_item(user_id, message_id, email_data):
    fetched_at = datetime.now(timezone.utc)

    with _connect_db() as connection:
        connection.execute("""
            INSERT INTO gmail_inbox_metadata_cache (
                user_id,
                message_id,
                email_json,
                fetched_at
            )
            VALUES (?, ?, ?, ?)
            ON CONFLICT(user_id, message_id)
            DO UPDATE SET
                email_json = excluded.email_json,
                fetched_at = excluded.fetched_at
        """, (
            str(user_id),
            str(message_id),
            json.dumps(email_data),
            fetched_at.isoformat(),
        ))

        connection.commit()

    return fetched_at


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
            INSERT INTO gmail_inbox_metadata_cache (
                user_id,
                message_id,
                email_json,
                fetched_at
            )
            VALUES (?, ?, ?, ?)
            ON CONFLICT(user_id, message_id)
            DO UPDATE SET
                email_json = excluded.email_json,
                fetched_at = excluded.fetched_at
        """, rows)

        connection.commit()


def _delete_old_inbox_cache_items(user_id, current_message_ids):
    """
    Delete obsolete cache entries in batches to avoid SQLite's
    maximum SQL parameter limit.
    """

    current_message_ids = [
        str(message_id)
        for message_id in current_message_ids
    ]

    with _connect_db() as connection:

        if not current_message_ids:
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

            connection.execute(
                "DELETE FROM current_gmail_ids"
            )

            connection.executemany(
                "INSERT OR IGNORE INTO current_gmail_ids (message_id) VALUES (?)",
                [(message_id,) for message_id in current_message_ids],
            )

            connection.execute("""
                DELETE FROM gmail_inbox_metadata_cache
                WHERE user_id = ?
                AND message_id NOT IN (
                    SELECT message_id FROM current_gmail_ids
                )
            """, (str(user_id),))

        connection.commit()


def _is_gmail_quota_error(exc):
    status = getattr(
        getattr(exc, "resp", None),
        "status",
        None,
    )

    error_text = str(exc).lower()

    if status == 429:
        return True

    if status == 403 and any(reason in error_text for reason in (
        "ratelimitexceeded",
        "userratelimitexceeded",
        "quotaexceeded",
        "dailylimitexceeded",
    )):
        return True

    return False


def _cached_emails_in_order(message_ids, cached):
    results = []

    for message_id in message_ids:
        item = cached.get(str(message_id))

        if item:
            results.append(item["email"])

    return results


def _cached_emails_recent_first(cached):
    """
    Return cached messages newest first when Gmail cannot
    currently provide the inbox message list.
    """

    items = list(cached.values())

    items.sort(
        key=lambda item: (
            str(item.get("email", {}).get("time", "")),
            item.get("fetched_at"),
        ),
        reverse=True,
    )

    return [
        item["email"]
        for item in items
    ]


# ============================================================
# PKCE VERIFIER STORAGE
# ============================================================

def _save_pkce_verifier(state, user_id, verifier):
    if not state or not user_id or not verifier:
        raise ValueError("Missing OAuth PKCE information.")

    encrypted_verifier = _get_fernet().encrypt(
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
            encrypted_verifier,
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
    return redirect(
        DEFAULT_FRONTEND_URL + "/?gmail=" + message
    )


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
        }

    credentials = _load_credentials(user_id)

    if not credentials:
        return {
            "connected": False,
            "gmail_address": None,
        }

    return {
        "connected": True,
        "gmail_address": _get_saved_gmail_address(user_id),
    }


def disconnect_gmail(user_id):
    _delete_credentials(user_id)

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
        mime_type = part.get("mimeType", "")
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
        body_text = re.sub(r"<[^>]+>", " ", body_html)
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

    return result


# ============================================================
# INTERNAL INBOX FETCH
# ============================================================

def _fetch_read_unread_emails_for_user_locked(user_id):
    user_id = str(user_id)

    # Load cache before making Gmail requests.
    cached = _load_inbox_cache(user_id)

    # If cooldown is active, use the saved cache.
    if _gmail_quota_cooldown_active(user_id):
        logger.warning(
            "Gmail quota cooldown active for user %s. "
            "Returning cached inbox metadata.",
            user_id,
        )

        return _cached_emails_recent_first(cached)

    service = get_gmail_service(user_id)

    if not service:
        if cached:
            logger.warning(
                "Gmail service unavailable for user %s. "
                "Returning cached inbox.",
                user_id,
            )

            return _cached_emails_recent_first(cached)

        raise RuntimeError(
            "Gmail is not connected or the connection has expired. "
            "Please connect Gmail again."
        )

    inbox_ids = []
    page_token = None

    # --------------------------------------------------------
    # STEP 1: Retrieve Gmail inbox message IDs.
    # --------------------------------------------------------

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

            logger.warning(
                "Gmail quota reached while listing inbox for user %s. "
                "Returning cached inbox.",
                user_id,
            )

            return _cached_emails_recent_first(cached)

        if cached:
            logger.exception(
                "Gmail inbox listing failed for user %s. "
                "Returning cached inbox.",
                user_id,
            )

            return _cached_emails_recent_first(cached)

        raise

    # --------------------------------------------------------
    # STEP 2: Remove obsolete cache entries.
    # --------------------------------------------------------

    _delete_old_inbox_cache_items(user_id, inbox_ids)

    # --------------------------------------------------------
    # STEP 3: Reuse fresh cached metadata.
    # --------------------------------------------------------

    now = datetime.now(timezone.utc)

    emails_by_id = {}
    ids_to_fetch = []

    for message_id in inbox_ids:
        message_id = str(message_id)
        cached_item = cached.get(message_id)

        if cached_item:
            age_seconds = (
                now - cached_item["fetched_at"]
            ).total_seconds()

            if age_seconds < GMAIL_INBOX_CACHE_TTL_SECONDS:
                emails_by_id[message_id] = cached_item["email"]
                continue

        ids_to_fetch.append(message_id)

    logger.info(
        "Gmail inbox user %s: %s total, %s cached, %s requiring metadata fetch.",
        user_id,
        len(inbox_ids),
        len(emails_by_id),
        len(ids_to_fetch),
    )

    # --------------------------------------------------------
    # STEP 4: Fetch missing or expired metadata.
    # --------------------------------------------------------

    fetched_items = []
    failed_ids = []
    quota_exceeded = False

    worker_local = threading.local()

    def fetch_one_metadata(message_id):
        worker_service = getattr(
            worker_local,
            "gmail_service",
            None,
        )

        if worker_service is None:
            worker_service = get_gmail_service(user_id)

            if not worker_service:
                raise RuntimeError(
                    "Could not create Gmail service for metadata retrieval."
                )

            worker_local.gmail_service = worker_service

        message = worker_service.users().messages().get(
            userId="me",
            id=message_id,
            format="metadata",
            metadataHeaders=["From", "Subject", "Date"],
        ).execute()

        return message_id, _format_email(message)

    if ids_to_fetch:

        executor = ThreadPoolExecutor(
            max_workers=GMAIL_METADATA_FETCH_WORKERS
        )

        future_to_id = {
            executor.submit(fetch_one_metadata, message_id): message_id
            for message_id in ids_to_fetch
        }

        try:
            for future in as_completed(future_to_id):

                message_id = future_to_id[future]

                try:
                    fetched_id, email_data = future.result()

                    emails_by_id[str(fetched_id)] = email_data

                    fetched_items.append(
                        (str(fetched_id), email_data)
                    )

                except HttpError as exc:

                    if _is_gmail_quota_error(exc):
                        quota_exceeded = True

                        logger.warning(
                            "Gmail API quota reached for user %s. "
                            "Stopping additional metadata requests.",
                            user_id,
                        )

                        for pending_future in future_to_id:
                            if not pending_future.done():
                                pending_future.cancel()

                        break

                    logger.exception(
                        "Could not retrieve Gmail metadata for message %s.",
                        message_id,
                    )

                    failed_ids.append(str(message_id))

                except Exception:
                    logger.exception(
                        "Unexpected metadata error for message %s.",
                        message_id,
                    )

                    failed_ids.append(str(message_id))

        finally:
            executor.shutdown(
                wait=True,
                cancel_futures=True,
            )

    # --------------------------------------------------------
    # STEP 5: Save successful metadata immediately.
    # --------------------------------------------------------

    if fetched_items:
        _save_inbox_cache_items(
            user_id,
            fetched_items,
        )

        logger.info(
            "Saved %s new Gmail metadata records for user %s.",
            len(fetched_items),
            user_id,
        )

    # --------------------------------------------------------
    # STEP 6: Preserve stale cached metadata when refresh fails.
    # --------------------------------------------------------

    for message_id in ids_to_fetch:
        message_id = str(message_id)

        if message_id in emails_by_id:
            continue

        cached_item = cached.get(message_id)

        if cached_item:
            emails_by_id[message_id] = cached_item["email"]

    if quota_exceeded:
        _set_gmail_quota_cooldown(user_id)

    # --------------------------------------------------------
    # STEP 7: Return available emails in Gmail inbox order.
    # --------------------------------------------------------

    ordered_emails = [
        emails_by_id[str(message_id)]
        for message_id in inbox_ids
        if str(message_id) in emails_by_id
    ]

    missing_count = len(inbox_ids) - len(ordered_emails)

    if missing_count:
        logger.warning(
            "Gmail inbox partially loaded for user %s. "
            "%s of %s messages are not yet available.",
            user_id,
            missing_count,
            len(inbox_ids),
        )

    logger.info(
        "Gmail inbox returned for user %s: %s available out of %s messages.",
        user_id,
        len(ordered_emails),
        len(inbox_ids),
    )

    # Do not raise an error merely because some metadata requests
    # were rate-limited. Return the available cached and new records.
    return ordered_emails


# ============================================================
# PUBLIC INBOX FETCH
# ============================================================

def fetch_read_unread_emails_for_user(user_id):
    if user_id is None or str(user_id).strip() == "":
        raise ValueError("A valid application user ID is required.")

    user_id = str(user_id).strip()

    fetch_lock = _get_gmail_fetch_lock(user_id)

    with fetch_lock:
        try:
            return _fetch_read_unread_emails_for_user_locked(user_id)

        except HttpError as exc:
            if _is_gmail_quota_error(exc):
                _set_gmail_quota_cooldown(user_id)

                cached = _load_inbox_cache(user_id)

                if cached:
                    logger.warning(
                        "Returning cached Gmail inbox after quota error "
                        "for user %s.",
                        user_id,
                    )

                    return _cached_emails_recent_first(cached)

            raise


# ============================================================
# FETCH ONE EMAIL BODY
# ============================================================

def fetch_email_content_for_user(user_id, email_id):
    service = get_gmail_service(user_id)

    if not service:
        raise RuntimeError("Gmail is not connected.")

    message = service.users().messages().get(
        userId="me",
        id=str(email_id),
        format="full",
    ).execute()

    return _format_email(message, include_body=True)


# ============================================================
# FETCH MULTIPLE EMAIL BODIES
# ============================================================

def fetch_email_bodies_for_user(user_id, email_ids):
    service = get_gmail_service(user_id)

    if not service:
        raise RuntimeError("Gmail is not connected.")

    results = {}

    for email_id in email_ids or []:
        try:
            message = service.users().messages().get(
                userId="me",
                id=str(email_id),
                format="full",
            ).execute()

            results[str(email_id)] = _format_email(
                message,
                include_body=True,
            )

        except HttpError:
            logger.exception(
                "Could not retrieve body for message %s",
                email_id,
            )

    return results


# ============================================================
# SEND EMAIL
# ============================================================

def send_gmail_message_for_user(
    user_id,
    to,
    subject,
    body,
    cc=None,
    bcc=None,
):
    service = get_gmail_service(user_id)

    if not service:
        raise RuntimeError("Gmail is not connected.")

    message = EmailMessage()
    message["To"] = to
    message["Subject"] = subject

    if cc:
        message["Cc"] = cc

    if bcc:
        message["Bcc"] = bcc

    message.set_content(body or "")

    encoded_message = base64.urlsafe_b64encode(
        message.as_bytes()
    ).decode("utf-8")

    return service.users().messages().send(
        userId="me",
        body={"raw": encoded_message},
    ).execute()


# ============================================================
# FLASK ROUTES
# ============================================================

def register_gmail_oauth_routes(app, get_user_id):
    init_gmail_oauth_db()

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

        except Exception as exc:
            logger.exception("Could not start Gmail OAuth.")

            return jsonify({
                "success": False,
                "error": str(exc),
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
                    "Google OAuth returned: %s",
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
                    "Please start the Gmail connection again."
                )

            flow = _create_google_flow(
                state=state,
                code_verifier=code_verifier,
            )

            flow.fetch_token(
                authorization_response=request.url
            )

            credentials = flow.credentials

            service = build(
                "gmail",
                "v1",
                credentials=credentials,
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

            logger.info(
                "Gmail connected successfully for application user %s.",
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
