
import os
import re
import json
import base64
import sqlite3
import logging
import threading
import time

from datetime import datetime, timezone
from email.utils import parseaddr, parsedate_to_datetime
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
from body_fetch_continuation import BodyFetchCoordinator, BodyJobStore, FetchOutcome
from database import auth_connection, using_postgres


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
GMAIL_HTTP_TIMEOUT_SECONDS = 20

# Fetch only a small number of new metadata records per refresh.
GMAIL_METADATA_FETCH_LIMIT = 25
GMAIL_BACKGROUND_BATCHES_PER_WORKER = 2
GMAIL_METADATA_MAX_RETRIES = 1
GMAIL_BACKGROUND_CONTINUE_DELAY_SECONDS = 2.0
GMAIL_METADATA_EVENT_LIMIT = 128
GMAIL_BACKGROUND_MAX_RETRY_RESUMES = 3
GMAIL_METADATA_JOB_RETRY_LIMIT = 1
GMAIL_API_BATCH_PACING_SECONDS = 2.0

# Keep the frontend batch limit compatible with the existing API.
GMAIL_BODY_BATCH_MAX = 200
GMAIL_BODY_REQUEST_BATCH_SIZE = 5

_GMAIL_FETCH_LOCKS = {}
_GMAIL_FETCH_LOCKS_GUARD = threading.Lock()
_GMAIL_QUOTA_COOLDOWNS = {}
_GMAIL_LIST_RETRY_ATTEMPTS = {}
_GMAIL_REFRESH_IN_PROGRESS = set()
_GMAIL_METADATA_PROGRESS = {}
_GMAIL_METADATA_JOBS = {}
_GMAIL_METADATA_EVENTS = {}
_GMAIL_METADATA_VERSIONS = {}
_GMAIL_LAST_BATCH_REQUEST_AT = {}
_GMAIL_BODY_JOB_STORE = None
_GMAIL_BODY_JOB_COORDINATOR = None
_GMAIL_BODY_JOB_GUARD = threading.Lock()
_GMAIL_BODY_FAILURE_CODES = {}
_GMAIL_BODY_RETRY_AFTER = {}


def _record_gmail_metadata_event(user_id, message_ids):
    message_ids = tuple(dict.fromkeys(str(value) for value in message_ids if value))
    if not message_ids:
        return _GMAIL_METADATA_VERSIONS.get(str(user_id), 0)

    user_id = str(user_id)
    with _GMAIL_FETCH_LOCKS_GUARD:
        version = _GMAIL_METADATA_VERSIONS.get(user_id, 0) + 1
        _GMAIL_METADATA_VERSIONS[user_id] = version
        events = _GMAIL_METADATA_EVENTS.setdefault(user_id, [])
        events.append((version, message_ids))
        if len(events) > GMAIL_METADATA_EVENT_LIMIT:
            del events[:-GMAIL_METADATA_EVENT_LIMIT]
        return version


def _set_gmail_metadata_progress(
    user_id,
    *,
    total_count,
    fetched_count,
    failed_count=0,
    status="partial",
    failure_code=None,
    termination_reason=None,
):
    user_id = str(user_id)
    total_count = None if total_count is None else max(0, int(total_count or 0))
    fetched_count = max(0, int(fetched_count or 0))
    if total_count is not None:
        fetched_count = min(total_count, fetched_count)
    with _GMAIL_FETCH_LOCKS_GUARD:
        _GMAIL_METADATA_PROGRESS[user_id] = {
            "total_count": total_count,
            "fetched_count": fetched_count,
            "pending_count": (
                max(0, total_count - fetched_count)
                if total_count is not None else None
            ),
            "failed_count": max(0, int(failed_count or 0)),
            "status": status,
            "failure_code": failure_code,
            "termination_reason": termination_reason,
            "version": _GMAIL_METADATA_VERSIONS.get(user_id, 0),
            "background_active": user_id in _GMAIL_REFRESH_IN_PROGRESS,
        }


def get_gmail_metadata_progress_for_user(user_id):
    user_id = str(user_id)
    with _GMAIL_FETCH_LOCKS_GUARD:
        progress = dict(_GMAIL_METADATA_PROGRESS.get(user_id, {}))
        active = user_id in _GMAIL_REFRESH_IN_PROGRESS
        version = _GMAIL_METADATA_VERSIONS.get(user_id, 0)

    if not progress:
        cached_count = len(_load_inbox_cache(user_id))
        return {
            "total_count": None,
            "fetched_count": cached_count,
            "pending_count": None,
            "failed_count": 0,
            "status": "checking",
            "version": version,
            "background_active": active,
        }

    progress["version"] = version
    progress["background_active"] = active
    return progress


def get_cached_gmail_inbox_for_user(user_id):
    user_id = str(user_id)
    return _cached_emails_recent_first(_load_inbox_cache(user_id))


def get_gmail_metadata_updates_for_user(user_id, since_version):
    user_id = str(user_id)
    since_version = max(0, int(since_version or 0))
    with _GMAIL_FETCH_LOCKS_GUARD:
        current_version = _GMAIL_METADATA_VERSIONS.get(user_id, 0)
        events = list(_GMAIL_METADATA_EVENTS.get(user_id, []))
        earliest_version = events[0][0] if events else current_version + 1
        reset_required = (
            since_version > current_version
            or since_version < earliest_version - 1
        )
        message_ids = []
        if not reset_required:
            for version, event_ids in events:
                if version > since_version:
                    message_ids.extend(event_ids)

    if reset_required:
        return None, current_version, True

    cached = _load_inbox_cache(user_id)
    updates = [
        cached[message_id]["email"]
        for message_id in dict.fromkeys(message_ids)
        if message_id in cached
    ]
    return updates, current_version, False


def _fetch_gmail_metadata_batch(service, user_id, message_ids):
    pending = list(dict.fromkeys(str(value) for value in message_ids if value))
    fetched = {}
    quota_reached = False
    failure_code = None

    for attempt in range(GMAIL_METADATA_MAX_RETRIES + 1):
        if not pending or quota_reached:
            break

        failed_this_attempt = []

        def _handle_metadata_response(request_id, response, exception):
            nonlocal quota_reached, failure_code
            if exception is not None:
                failure_code = _safe_gmail_failure_code(exception)
                logger.warning(
                    "Gmail metadata item failed; account-scoped retry pending "
                    "(failure_code=%s).",
                    _safe_gmail_failure_code(exception),
                )
                failed_this_attempt.append(str(request_id))
                if isinstance(exception, HttpError) and _is_gmail_quota_error(exception):
                    quota_reached = True
                    _set_gmail_quota_cooldown(user_id)
                return
            try:
                email_data = _format_email(response)
                fetched[str(request_id)] = email_data
                _save_inbox_cache_item(user_id, str(request_id), email_data)
            except Exception:
                logger.exception("Could not process Gmail metadata response.")
                failed_this_attempt.append(str(request_id))

        batch_request = service.new_batch_http_request(
            callback=_handle_metadata_response
        )
        for message_id in pending:
            batch_request.add(
                service.users().messages().get(
                    userId="me",
                    id=message_id,
                    format="metadata",
                    metadataHeaders=["From", "Subject", "Date"],
                ),
                request_id=message_id,
            )

        try:
            _pace_gmail_api_batch(user_id)
            batch_request.execute()
        except Exception as exc:
            failure_code = _safe_gmail_failure_code(exc)
            logger.warning(
                "Gmail metadata batch failed; account-scoped retry pending "
                "(failure_code=%s, item_count=%s).",
                _safe_gmail_failure_code(exc),
                len(pending),
            )
            if isinstance(exc, HttpError) and _is_gmail_quota_error(exc):
                quota_reached = True
                _set_gmail_quota_cooldown(user_id)
            failed_this_attempt.extend(pending)

        pending = [
            message_id
            for message_id in dict.fromkeys(failed_this_attempt)
            if message_id not in fetched
        ]
        if pending and attempt < GMAIL_METADATA_MAX_RETRIES and not quota_reached:
            time.sleep(0.25 * (attempt + 1))

    return fetched, pending, quota_reached, failure_code


def _safe_gmail_failure_code(exc):
    """Return a non-sensitive diagnostic category without error payloads."""
    if isinstance(exc, HttpError):
        status = getattr(getattr(exc, "resp", None), "status", None)
        if _is_gmail_quota_error(exc):
            quota_reason = _safe_gmail_quota_reason(exc)
            status_code = f"http_{status}" if isinstance(status, int) else "http_unknown"
            return f"gmail_quota_{status_code}_{quota_reason}"
        if isinstance(status, int):
            return f"gmail_http_{status}"
    if isinstance(exc, TimeoutError) or "timeout" in type(exc).__name__.casefold():
        return "transport_timeout"
    if isinstance(exc, (OSError, httplib2.HttpLib2Error)):
        return "network_error"
    return "transport_error"


def _safe_gmail_quota_reason(exc):
    """Map Google's structured quota reason to a fixed, non-sensitive label."""
    try:
        payload = getattr(exc, "content", b"")
        if isinstance(payload, bytes):
            payload = payload.decode("utf-8", errors="ignore")
        parsed = json.loads(payload) if isinstance(payload, str) else {}
        errors = parsed.get("error", {}).get("errors", [])
        reasons = {
            str(item.get("reason", "")).casefold()
            for item in errors
            if isinstance(item, dict)
        }
    except (TypeError, ValueError, AttributeError):
        reasons = set()

    safe_labels = {
        "userratelimitexceeded": "user_rate_limit",
        "ratelimitexceeded": "rate_limit",
        "quotaexceeded": "quota_exceeded",
        "dailylimitexceeded": "daily_limit",
    }
    for reason, label in safe_labels.items():
        if reason in reasons:
            return label
    return "reason_unavailable"


def _refresh_gmail_in_background(user_id):
    user_id = str(user_id)
    worker_failed = False
    failure_code = None

    try:
        with _get_gmail_fetch_lock(user_id):
            with _GMAIL_FETCH_LOCKS_GUARD:
                has_job = user_id in _GMAIL_METADATA_JOBS
            if not has_job:
                _fetch_read_unread_emails_for_user_locked(user_id)

        for _ in range(GMAIL_BACKGROUND_BATCHES_PER_WORKER):
            with _get_gmail_fetch_lock(user_id):
                state = _continue_gmail_metadata_job_locked(user_id)
            if not state.get("has_pending") or state.get("paused"):
                break
            time.sleep(0.1)
    except Exception as exc:
        worker_failed = True
        failure_code = _safe_gmail_failure_code(exc)
        logger.error(
            "Background Gmail inbox refresh failed (failure_code=%s).",
            failure_code,
        )
        progress = get_gmail_metadata_progress_for_user(user_id)
        if progress.get("total_count") is not None:
            _set_gmail_metadata_progress(
                user_id,
                total_count=progress["total_count"],
                fetched_count=progress.get("fetched_count", 0),
                failed_count=max(
                    progress.get("failed_count", 0),
                    progress.get("pending_count") or 0,
                ),
                status="retrying",
                failure_code=failure_code,
                termination_reason="worker_error_retry_scheduled",
            )
    finally:
        schedule_delay = None
        schedule_resume = False
        quota_cooldown_active = _gmail_quota_cooldown_active(user_id)
        with _GMAIL_FETCH_LOCKS_GUARD:
            _GMAIL_REFRESH_IN_PROGRESS.discard(user_id)
            progress = dict(_GMAIL_METADATA_PROGRESS.get(user_id, {}))
            job = _GMAIL_METADATA_JOBS.get(user_id)
            if job and progress.get("status") == "fetching":
                progress["status"] = "partial"
            if job and job.get("pending_ids"):
                if quota_cooldown_active:
                    resumes = int(job.get("quota_resume_attempts", 0))
                    if resumes < GMAIL_BACKGROUND_MAX_RETRY_RESUMES:
                        job["quota_resume_attempts"] = resumes + 1
                        progress["status"] = "retrying"
                        progress["failure_code"] = (
                            progress.get("failure_code") or "gmail_quota_cooldown"
                        )
                        progress["termination_reason"] = "quota_cooldown_retry_scheduled"
                        schedule_delay = GMAIL_QUOTA_COOLDOWN_SECONDS + 1
                        schedule_resume = True
                    else:
                        progress["status"] = "failed"
                        progress["termination_reason"] = "quota_retry_limit_reached"
                elif worker_failed:
                    retries = int(job.get("worker_retry_attempts", 0))
                    if retries < GMAIL_BACKGROUND_MAX_RETRY_RESUMES:
                        job["worker_retry_attempts"] = retries + 1
                        schedule_delay = min(2 ** (retries + 1), 8)
                        schedule_resume = True
                    else:
                        progress["status"] = "failed"
                        progress["termination_reason"] = "worker_retry_limit_reached"
                else:
                    schedule_delay = GMAIL_BACKGROUND_CONTINUE_DELAY_SECONDS
                    schedule_resume = True
            elif (
                not job
                and progress.get("status") == "paused"
                and progress.get("total_count") is None
                and quota_cooldown_active
            ):
                retries = int(_GMAIL_LIST_RETRY_ATTEMPTS.get(user_id, 0))
                if retries < GMAIL_BACKGROUND_MAX_RETRY_RESUMES:
                    _GMAIL_LIST_RETRY_ATTEMPTS[user_id] = retries + 1
                    progress["status"] = "retrying"
                    progress["failure_code"] = (
                        progress.get("failure_code") or "gmail_quota_cooldown"
                    )
                    progress["termination_reason"] = "quota_list_retry_scheduled"
                    schedule_delay = GMAIL_QUOTA_COOLDOWN_SECONDS + 1
                    schedule_resume = True
                else:
                    progress["status"] = "failed"
                    progress["termination_reason"] = "quota_list_retry_limit_reached"
            if progress.get("status") == "complete":
                _GMAIL_LIST_RETRY_ATTEMPTS.pop(user_id, None)
            if progress:
                progress["background_active"] = False
                _GMAIL_METADATA_PROGRESS[user_id] = progress

        if schedule_resume and schedule_delay is not None:
            timer = threading.Timer(
                schedule_delay,
                _start_gmail_background_refresh,
                args=(user_id,),
            )
            timer.daemon = True
            timer.start()
        elif get_gmail_metadata_progress_for_user(user_id).get("status") == "complete":
            # Metadata completion is the durable handoff point for body retrieval.
            try:
                ensure_gmail_body_fetch_for_user(user_id)
            except Exception:
                logger.warning("Could not schedule body continuation after metadata completion.")


def _start_gmail_background_refresh(user_id):
    user_id = str(user_id)

    with _GMAIL_FETCH_LOCKS_GUARD:
        if user_id in _GMAIL_REFRESH_IN_PROGRESS:
            return
        _GMAIL_REFRESH_IN_PROGRESS.add(user_id)
        progress = _GMAIL_METADATA_PROGRESS.get(user_id)
        if progress and isinstance(progress.get("pending_count"), int) and progress["pending_count"] > 0:
            progress["status"] = "fetching"
            progress["background_active"] = True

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


def _set_gmail_quota_cooldown(user_id, retry_after_seconds=None):
    delay = max(
        GMAIL_QUOTA_COOLDOWN_SECONDS,
        max(0, int(retry_after_seconds or 0)),
    )
    with _GMAIL_FETCH_LOCKS_GUARD:
        _GMAIL_QUOTA_COOLDOWNS[str(user_id)] = (
            time.monotonic() + delay
        )


def _gmail_retry_after_seconds(exc):
    response = getattr(exc, "resp", None)
    if response is None or not hasattr(response, "get"):
        return 0
    value = response.get("retry-after") or response.get("Retry-After")
    if value is None:
        return 0
    try:
        return max(0, int(float(value)))
    except (TypeError, ValueError):
        try:
            retry_at = parsedate_to_datetime(str(value))
            if retry_at.tzinfo is None:
                retry_at = retry_at.replace(tzinfo=timezone.utc)
            return max(0, int((retry_at - datetime.now(timezone.utc)).total_seconds()))
        except (TypeError, ValueError, OverflowError):
            return 0


def _pace_gmail_api_batch(user_id):
    """Pace per-user Gmail retrieval batches below the observed quota burst."""
    user_id = str(user_id)
    with _GMAIL_FETCH_LOCKS_GUARD:
        last_request_at = _GMAIL_LAST_BATCH_REQUEST_AT.get(user_id)
        wait_seconds = 0.0
        if last_request_at is not None:
            wait_seconds = max(
                0.0,
                GMAIL_API_BATCH_PACING_SECONDS - (time.monotonic() - last_request_at),
            )
    if wait_seconds > 0:
        time.sleep(wait_seconds)
    with _GMAIL_FETCH_LOCKS_GUARD:
        _GMAIL_LAST_BATCH_REQUEST_AT[user_id] = time.monotonic()


def get_gmail_quota_retry_after_seconds_for_user(user_id):
    """Return a bounded retry delay without exposing quota or token details."""
    with _GMAIL_FETCH_LOCKS_GUARD:
        expiry = _GMAIL_QUOTA_COOLDOWNS.get(str(user_id))
        if expiry is None:
            return 0
        remaining = max(0, int(expiry - time.monotonic() + 0.999))
        if remaining == 0:
            _GMAIL_QUOTA_COOLDOWNS.pop(str(user_id), None)
        return remaining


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
    production_token_db = os.path.abspath(
        os.path.join(BASE_DIR, "gmail_oauth_tokens.sqlite3")
    )
    requested_db = os.path.abspath(TOKEN_DB)

    if using_postgres() and requested_db == production_token_db:
        return auth_connection()

    connection = sqlite3.connect(TOKEN_DB, timeout=30)
    connection.row_factory = sqlite3.Row
    return connection


def init_gmail_oauth_db():
    if using_postgres():
        _ensure_gmail_body_job_coordinator()
        return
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

    _ensure_gmail_body_job_coordinator()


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
                INSERT INTO current_gmail_ids (message_id)
                VALUES (?) ON CONFLICT (message_id) DO NOTHING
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


def _classify_gmail_body_failure(exc):
    status_code = getattr(getattr(exc, "resp", None), "status", None)
    retry_after = _gmail_retry_after_seconds(exc)
    if isinstance(exc, HttpError) and _is_gmail_quota_error(exc):
        return "gmail_quota", retry_after, False, True
    if status_code in (401, 403):
        return "gmail_authorization_required", retry_after, True, False
    if status_code in (408, 429) or (isinstance(status_code, int) and status_code >= 500):
        return "gmail_transient_failure", retry_after, False, False
    return "gmail_body_unavailable", retry_after, False, False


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
            INSERT INTO gmail_oauth_pkce
                (state, user_id, encrypted_verifier, created_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT (state) DO UPDATE SET
                user_id = EXCLUDED.user_id,
                encrypted_verifier = EXCLUDED.encrypted_verifier,
                created_at = EXCLUDED.created_at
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

def _build_gmail_authorized_http(credentials):
    """Create a verified Gmail transport using the configured local CA bundle."""
    ca_bundle = (
        os.getenv("REQUESTS_CA_BUNDLE", "").strip()
        or os.getenv("SSL_CERT_FILE", "").strip()
    )
    if ca_bundle and not os.path.isfile(ca_bundle):
        raise RuntimeError("Configured HTTPS CA bundle is unavailable.")

    gmail_http = httplib2.Http(
        ca_certs=ca_bundle or None,
        timeout=GMAIL_HTTP_TIMEOUT_SECONDS,
    )
    return AuthorizedHttp(credentials, http=gmail_http)


def get_gmail_service(user_id):
    credentials = _load_credentials(user_id)

    if not credentials:
        return None

    try:
        authorized_http = _build_gmail_authorized_http(credentials)
        return build(
            "gmail",
            "v1",
            http=authorized_http,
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

def _continue_gmail_metadata_job_locked(user_id):
    """Fetch one bounded metadata page from the account's in-memory job."""
    user_id = str(user_id)
    with _GMAIL_FETCH_LOCKS_GUARD:
        job = _GMAIL_METADATA_JOBS.get(user_id)
        if not job or not job.get("pending_ids"):
            progress = dict(_GMAIL_METADATA_PROGRESS.get(user_id, {}))
            return {
                "has_pending": False,
                "paused": progress.get("status") == "paused",
            }
        batch_ids = job["pending_ids"][:GMAIL_METADATA_FETCH_LIMIT]
        job["pending_ids"] = job["pending_ids"][GMAIL_METADATA_FETCH_LIMIT:]

    if _gmail_quota_cooldown_active(user_id):
        with _GMAIL_FETCH_LOCKS_GUARD:
            job = _GMAIL_METADATA_JOBS.get(user_id)
            if job:
                job["pending_ids"] = batch_ids + job.get("pending_ids", [])
                progress_values = (
                    job["total_count"],
                    job["fetched_count"],
                    len(job.get("failed_ids", set())),
                )
            else:
                progress_values = None
        if progress_values:
            _set_gmail_metadata_progress(
                user_id,
                total_count=progress_values[0],
                fetched_count=progress_values[1],
                failed_count=progress_values[2],
                status="paused",
            )
        return {"has_pending": True, "paused": True}

    service = get_gmail_service(user_id)
    if not service:
        with _GMAIL_FETCH_LOCKS_GUARD:
            job = _GMAIL_METADATA_JOBS.get(user_id)
            if job:
                job["failed_ids"].update(batch_ids)
                remaining = bool(job.get("pending_ids"))
                progress_values = (
                    job["total_count"],
                    job["fetched_count"],
                    len(job["failed_ids"]),
                )
                if not remaining:
                    _GMAIL_METADATA_JOBS.pop(user_id, None)
            else:
                remaining = False
                progress_values = None
        if progress_values:
            _set_gmail_metadata_progress(
                user_id,
                total_count=progress_values[0],
                fetched_count=progress_values[1],
                failed_count=progress_values[2],
                status="fetching" if remaining else "failed",
            )
        return {"has_pending": remaining, "paused": False}

    fetched, failed_ids, quota_reached, failure_code = _fetch_gmail_metadata_batch(
        service,
        user_id,
        batch_ids,
    )
    cache = _load_inbox_cache(user_id)

    with _GMAIL_FETCH_LOCKS_GUARD:
        job = _GMAIL_METADATA_JOBS.get(user_id)
        if not job:
            return {"has_pending": False, "paused": quota_reached}

        job["failed_ids"].update(failed_ids)
        job["failed_ids"].difference_update(fetched.keys())
        retry_counts = job.setdefault("retry_counts", {})
        retry_ids = []
        for message_id in failed_ids:
            attempts = int(retry_counts.get(message_id, 0))
            if attempts < GMAIL_METADATA_JOB_RETRY_LIMIT:
                retry_counts[message_id] = attempts + 1
                retry_ids.append(message_id)
        if retry_ids:
            already_pending = set(job.get("pending_ids", []))
            job["pending_ids"].extend(
                message_id for message_id in retry_ids
                if message_id not in already_pending
            )
            job["failed_ids"].difference_update(retry_ids)
        job["fetched_count"] = sum(
            1 for message_id in job["inbox_ids"] if message_id in cache
        )
        pending = bool(job.get("pending_ids"))
        missing = job["fetched_count"] < job["total_count"]

        if quota_reached:
            status = "paused"
            failure_code = failure_code or "gmail_quota"
            termination_reason = "quota_cooldown_retry_scheduled"
        elif not missing:
            status = "complete"
            failure_code = None
            termination_reason = None
        elif pending:
            status = "fetching"
            failure_code = "metadata_item_retry" if failed_ids else None
            termination_reason = None
        else:
            status = "failed"
            failure_code = "metadata_items_unavailable"
            termination_reason = "metadata_retry_limit_reached"

        progress_values = (
            job["total_count"],
            job["fetched_count"],
            len(job["failed_ids"]),
        )
        if not pending:
            _GMAIL_METADATA_JOBS.pop(user_id, None)

    _record_gmail_metadata_event(user_id, fetched.keys())
    _set_gmail_metadata_progress(
        user_id,
        total_count=progress_values[0],
        fetched_count=progress_values[1],
        failed_count=progress_values[2],
        status=status,
        failure_code=failure_code,
        termination_reason=termination_reason,
    )
    return {"has_pending": pending, "paused": quota_reached}

def _fetch_read_unread_emails_for_user_locked(user_id):
    user_id = str(user_id)
    cached = _load_inbox_cache(user_id)

    if _gmail_quota_cooldown_active(user_id):
        logger.warning(
            "Gmail cooldown active for user %s. Returning cached inbox.",
            user_id,
        )
        _set_gmail_metadata_progress(
            user_id,
            total_count=None,
            fetched_count=len(cached),
            status="paused",
        )
        return _cached_emails_recent_first(cached)

    service = get_gmail_service(user_id)

    if not service:
        if cached:
            _set_gmail_metadata_progress(
                user_id,
                total_count=None,
                fetched_count=len(cached),
                status="unavailable",
            )
            return _cached_emails_recent_first(cached)

        raise RuntimeError(
            "Gmail is not connected or the connection has expired. "
            "Please connect Gmail again."
        )

    inbox_ids = []
    page_token = None

    try:
        while True:
            _pace_gmail_api_batch(user_id)
            response = service.users().messages().list(
                userId="me",
                labelIds=["INBOX"],
                maxResults=500,
                pageToken=page_token,
            ).execute(num_retries=GMAIL_METADATA_MAX_RETRIES)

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
                "Gmail inbox listing paused (failure_code=%s).",
                _safe_gmail_failure_code(exc),
            )
            _set_gmail_metadata_progress(
                user_id,
                total_count=None,
                fetched_count=len(cached),
                status="paused",
                failure_code=_safe_gmail_failure_code(exc),
                termination_reason="quota_cooldown_retry_scheduled",
            )
            return _cached_emails_recent_first(cached)

        if cached:
            logger.exception(
                "Inbox listing failed; returning cached inbox."
            )
            return _cached_emails_recent_first(cached)

        raise

    inbox_ids = list(dict.fromkeys(str(value) for value in inbox_ids if value))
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

    fetched, failed_ids, quota_reached, failure_code = _fetch_gmail_metadata_batch(
        service,
        user_id,
        ids_to_fetch,
    )
    emails_by_id.update(fetched)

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

    remaining_ids = list(dict.fromkeys(
        [
            str(message_id)
            for message_id in stale_ids[GMAIL_METADATA_FETCH_LIMIT:]
        ]
        + [str(message_id) for message_id in failed_ids]
    ))
    fetched_count = len(ordered_emails)
    _record_gmail_metadata_event(user_id, fetched.keys())

    with _GMAIL_FETCH_LOCKS_GUARD:
        if remaining_ids:
            _GMAIL_METADATA_JOBS[user_id] = {
                "inbox_ids": [str(value) for value in inbox_ids],
                "pending_ids": remaining_ids,
                "total_count": len(inbox_ids),
                "fetched_count": fetched_count,
                "failed_ids": set(failed_ids),
                "retry_counts": {},
                "quota_resume_attempts": 0,
                "worker_retry_attempts": 0,
            }
        else:
            _GMAIL_METADATA_JOBS.pop(user_id, None)

    status = (
        "paused" if quota_reached
        else "partial" if fetched_count < len(inbox_ids)
        else "complete"
    )
    _set_gmail_metadata_progress(
        user_id,
        total_count=len(inbox_ids),
        fetched_count=fetched_count,
        failed_count=len(failed_ids),
        status=status,
        failure_code=(failure_code if failed_ids or quota_reached else None),
        termination_reason=("quota_cooldown_retry_scheduled" if quota_reached else None),
    )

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

def fetch_read_unread_emails_for_user(user_id, start_background=True):
    if user_id is None or str(user_id).strip() == "":
        raise ValueError("A valid application user ID is required.")

    user_id = str(user_id).strip()

    # Return this user's cached inbox immediately.
    cached = _load_inbox_cache(user_id)

    if cached:
        if start_background and not _gmail_quota_cooldown_active(user_id):
            _start_gmail_background_refresh(user_id)

        return _cached_emails_recent_first(cached)

    # First-time users still need an initial synchronous Gmail fetch.
    with _get_gmail_fetch_lock(user_id):
        try:
            initial_emails = _fetch_read_unread_emails_for_user_locked(user_id)

        except HttpError as exc:
            if _is_gmail_quota_error(exc):
                _set_gmail_quota_cooldown(user_id)
                cached = _load_inbox_cache(user_id)

                if cached:
                    return _cached_emails_recent_first(cached)

            raise

    with _GMAIL_FETCH_LOCKS_GUARD:
        has_more_metadata = bool(
            _GMAIL_METADATA_JOBS.get(user_id, {}).get("pending_ids")
        )
    if start_background and has_more_metadata and not _gmail_quota_cooldown_active(user_id):
        _start_gmail_background_refresh(user_id)

    return initial_emails


# ============================================================
# FETCH ONE EMAIL BODY
# ============================================================

def fetch_email_content_for_user(user_id, email_id):
    if user_id is None or str(user_id).strip() == "":
        raise ValueError("A valid application user ID is required.")
    with _get_gmail_fetch_lock(str(user_id).strip()):
        return _fetch_email_content_for_user_locked(user_id, email_id)


def _fetch_email_content_for_user_locked(user_id, email_id):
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
        _pace_gmail_api_batch(user_id)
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
    with _get_gmail_fetch_lock(str(user_id).strip()):
        return _fetch_email_bodies_for_user_locked(user_id, email_ids)


def _fetch_email_bodies_for_user_locked(user_id, email_ids):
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

    with _GMAIL_FETCH_LOCKS_GUARD:
        _GMAIL_BODY_FAILURE_CODES.pop(user_id, None)
        _GMAIL_BODY_RETRY_AFTER.pop(user_id, None)

    if _gmail_quota_cooldown_active(user_id):
        with _GMAIL_FETCH_LOCKS_GUARD:
            _GMAIL_BODY_FAILURE_CODES[user_id] = "gmail_quota"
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
        gmail_status = get_gmail_status(user_id)
        if gmail_status.get("reauthorization_required") or not gmail_status.get("connected"):
            with _GMAIL_FETCH_LOCKS_GUARD:
                _GMAIL_BODY_FAILURE_CODES[user_id] = "gmail_authorization_required"
        if results:
            return results
        raise RuntimeError("Gmail is not connected.")

    # Controlled Gmail batch retrieval; keep requests bounded and user-scoped.
    quota_reached = False
    permanent_authorization_failure = False
    batch_size = GMAIL_BODY_REQUEST_BATCH_SIZE

    for offset in range(0, len(missing_ids), batch_size):
        if quota_reached or _gmail_quota_cooldown_active(user_id):
            break

        batch_ids = missing_ids[offset:offset + batch_size]
        pending_ids = list(batch_ids)
        for attempt in range(GMAIL_METADATA_MAX_RETRIES + 1):
            failed_this_attempt = []

            def _handle_body_response(request_id, response, exception):
                nonlocal quota_reached, permanent_authorization_failure
                if exception is not None:
                    failure_code, retry_after, is_permanent_auth, is_quota = (
                        _classify_gmail_body_failure(exception)
                    )
                    if is_quota:
                        _set_gmail_quota_cooldown(user_id, retry_after)
                        quota_reached = True
                    if is_permanent_auth:
                        permanent_authorization_failure = True
                    with _GMAIL_FETCH_LOCKS_GUARD:
                        _GMAIL_BODY_FAILURE_CODES[user_id] = failure_code
                        if retry_after:
                            _GMAIL_BODY_RETRY_AFTER[user_id] = max(
                                int(_GMAIL_BODY_RETRY_AFTER.get(user_id, 0)),
                                retry_after,
                            )
                    logger.warning(
                        "Gmail body item failed; account-scoped retry pending "
                        "(failure_code=%s).",
                        failure_code,
                    )
                    failed_this_attempt.append(str(request_id))
                    return

                try:
                    formatted = _format_email(response, include_body=True)
                    if not _has_email_body(formatted):
                        failed_this_attempt.append(str(request_id))
                        return
                    results[str(request_id)] = formatted
                    _save_email_body_cache_item(user_id, str(request_id), formatted)
                except Exception:
                    failed_this_attempt.append(str(request_id))
                    logger.exception("Could not process Gmail body response.")

            batch_request = service.new_batch_http_request(callback=_handle_body_response)
            for email_id in pending_ids:
                request = service.users().messages().get(
                    userId="me",
                    id=email_id,
                    format="full",
                )
                batch_request.add(request, request_id=email_id)

            try:
                _pace_gmail_api_batch(user_id)
                batch_request.execute()
            except Exception as exc:
                logger.warning(
                    "Gmail body batch failed; account-scoped retry pending "
                    "(failure_code=%s, item_count=%s).",
                    _safe_gmail_failure_code(exc),
                    len(pending_ids),
                )
                failure_code, retry_after, is_permanent_auth, is_quota = (
                    _classify_gmail_body_failure(exc)
                )
                if is_quota:
                    _set_gmail_quota_cooldown(user_id, retry_after)
                    quota_reached = True
                if is_permanent_auth:
                    permanent_authorization_failure = True
                with _GMAIL_FETCH_LOCKS_GUARD:
                    _GMAIL_BODY_FAILURE_CODES[user_id] = failure_code
                    if retry_after:
                        _GMAIL_BODY_RETRY_AFTER[user_id] = max(
                            int(_GMAIL_BODY_RETRY_AFTER.get(user_id, 0)),
                            retry_after,
                        )
                failed_this_attempt.extend(pending_ids)

            pending_ids = [
                email_id for email_id in dict.fromkeys(failed_this_attempt)
                if email_id not in results
            ]
            if (
                not pending_ids or quota_reached or permanent_authorization_failure
                or attempt >= GMAIL_METADATA_MAX_RETRIES
            ):
                break
            time.sleep(0.25 * (attempt + 1))

    logger.info(
        "Body fetch user %s: %s usable bodies from %s requested IDs.",
        user_id,
        len(results),
        len(cleaned_ids),
    )

    return results


def _get_missing_gmail_body_ids(user_id):
    user_id = str(user_id)
    connection = _connect_db()
    try:
        rows = connection.execute("""
            SELECT metadata.message_id
            FROM gmail_inbox_metadata_cache AS metadata
            WHERE metadata.user_id = ?
              AND NOT EXISTS (
                  SELECT 1 FROM gmail_email_body_cache AS body
                  WHERE body.user_id = metadata.user_id
                    AND body.message_id = metadata.message_id
              )
            ORDER BY metadata.fetched_at DESC, metadata.message_id
        """, (user_id,)).fetchall()
    finally:
        connection.close()
    return [str(row[0]) for row in rows]


def _get_gmail_metadata_count(user_id):
    connection = _connect_db()
    try:
        row = connection.execute(
            "SELECT COUNT(*) FROM gmail_inbox_metadata_cache WHERE user_id = ?",
            (str(user_id),),
        ).fetchone()
    finally:
        connection.close()
    return int(row[0] if row else 0)


def _fetch_missing_gmail_bodies_for_job(user_id, email_ids):
    user_id = str(user_id)
    try:
        results = fetch_email_bodies_for_user(user_id, email_ids)
    except Exception:
        logger.warning("Background Gmail body fetch failed (failure_code=body_fetch_error).")
        results = {}

    with _GMAIL_FETCH_LOCKS_GUARD:
        failure_code = _GMAIL_BODY_FAILURE_CODES.pop(user_id, None)
        response_retry_after = int(_GMAIL_BODY_RETRY_AFTER.pop(user_id, 0) or 0)
    pending_ids = _get_missing_gmail_body_ids(user_id)
    retry_after = max(
        response_retry_after,
        get_gmail_quota_retry_after_seconds_for_user(user_id),
    )
    status = get_gmail_status(user_id)
    permanent_auth = (
        failure_code == "gmail_authorization_required"
        or status.get("reauthorization_required") is True
        or status.get("connected") is False
    )
    if permanent_auth:
        failure_code = "gmail_authorization_required"
    elif retry_after > 0:
        failure_code = "gmail_quota"
    elif pending_ids and not failure_code:
        failure_code = "body_fetch_no_progress"
    return FetchOutcome(
        cached_ids=frozenset(str(value) for value in results),
        failure_code=failure_code,
        retry_after_seconds=retry_after,
        permanent_authorization_failure=permanent_auth,
    )


def _ensure_gmail_body_job_coordinator():
    global _GMAIL_BODY_JOB_STORE, _GMAIL_BODY_JOB_COORDINATOR
    with _GMAIL_BODY_JOB_GUARD:
        if _GMAIL_BODY_JOB_COORDINATOR is None:
            _GMAIL_BODY_JOB_STORE = BodyJobStore(TOKEN_DB)
            _GMAIL_BODY_JOB_COORDINATOR = BodyFetchCoordinator(
                store=_GMAIL_BODY_JOB_STORE,
                get_missing_ids=_get_missing_gmail_body_ids,
                get_total_count=_get_gmail_metadata_count,
                fetch_missing=_fetch_missing_gmail_bodies_for_job,
                gmail_batch_size=GMAIL_BODY_REQUEST_BATCH_SIZE,
                batches_per_cycle=GMAIL_BACKGROUND_BATCHES_PER_WORKER,
                max_retry_cycles=GMAIL_BACKGROUND_MAX_RETRY_RESUMES,
                quota_cooldown_seconds=GMAIL_QUOTA_COOLDOWN_SECONDS,
                continue_delay_seconds=GMAIL_BACKGROUND_CONTINUE_DELAY_SECONDS,
            )
        return _GMAIL_BODY_JOB_COORDINATOR


def ensure_gmail_body_fetch_for_user(user_id):
    if user_id is None or str(user_id).strip() == "":
        raise ValueError("A valid application user ID is required.")
    return _ensure_gmail_body_job_coordinator().ensure(str(user_id).strip())


def get_gmail_body_fetch_progress_for_user(user_id):
    if user_id is None or str(user_id).strip() == "":
        raise ValueError("A valid application user ID is required.")
    return _ensure_gmail_body_job_coordinator().status(str(user_id).strip())


def retry_gmail_body_fetch_for_user(user_id):
    if user_id is None or str(user_id).strip() == "":
        raise ValueError("A valid application user ID is required.")
    user_id = str(user_id).strip()
    connection = get_gmail_status(user_id)
    if not connection.get("connected") or connection.get("reauthorization_required"):
        coordinator = _ensure_gmail_body_job_coordinator()
        progress = coordinator.status(user_id)
        if progress.get("missing_body_count"):
            coordinator.store.write(
                user_id, status="authorization_required",
                total_count=progress["total_count"],
                cached_count=progress["cached_body_count"],
                failure_code="gmail_authorization_required",
                next_retry_at=None,
            )
        return coordinator.status(user_id)
    return _ensure_gmail_body_job_coordinator().manual_retry(
        user_id, authorization_validated=True
    )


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

            authorized_http = _build_gmail_authorized_http(credentials)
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


