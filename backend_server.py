
import os
import re
import json
import html
import hashlib
import uuid
import sqlite3
import threading
import logging

from datetime import datetime, timezone
from email.utils import parseaddr

from dotenv import load_dotenv
import joblib
from flask import Flask, jsonify, request
from flask_cors import CORS

from poc1_email_status import (
    fetch_read_unread_emails,
    fetch_email_content,
    fetch_email_bodies_by_uid,
)
from email_flooding_poc import analyze_email_flooding
from src.pages.poc7_flooding_candidate4_20261223.candidate_impl import (
    analyze_email_flooding as analyze_email_flooding_poc7,
)
from backend.security_analysis import analyze_email, _load_model as load_security_model
from auth_api import init_auth, get_current_user
from database import (
    auth_connection as shared_auth_connection,
    mail_connection as shared_mail_connection,
    using_postgres,
)

from gmail_oauth import (
    register_gmail_oauth_routes,
    fetch_read_unread_emails_for_user,
    fetch_email_content_for_user,
    fetch_email_bodies_for_user,
    get_gmail_metadata_progress_for_user,
    get_gmail_metadata_updates_for_user,
    get_cached_gmail_inbox_for_user,
    get_gmail_quota_retry_after_seconds_for_user,
    ensure_gmail_body_fetch_for_user,
    get_gmail_body_fetch_progress_for_user,
    retry_gmail_body_fetch_for_user,
    _start_gmail_background_refresh,
    _load_email_body_cache,
    get_gmail_status,
    send_gmail_message_for_user,
    GmailConnectionMissingError,
    GmailReauthorizationRequiredError,
)

from src.pages.poc4_12_category_candidate_20261225.integration_adapter import (
    categorize_email as categorize_poc4_hybrid,
)
from src.pages.poc4_12_category_candidate_20261225.candidate_impl import (
    load_model_c_artifact,
)


# POC2 - Frozen selected Spam/Ham model adapter.
from src.pages.poc2_selected_model import (
    POC2ModelError,
    load_selected_model,
    predict_poc2_email,
    unavailable_poc2_result,
)


# ---------------------------------------------------------
# APP CONFIGURATION
# ---------------------------------------------------------

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))

app = Flask(__name__)

CORS(
    app,
    supports_credentials=True,
    resources={
        r"/api/*": {
            "origins": [
                "https://localhost:5173",
                "https://localhost:5174",
                "https://127.0.0.1:5173",
                "https://127.0.0.1:5174",
                "https://localhost:5175",
                "https://127.0.0.1:5175",
                "https://phishsense-b64.pages.dev",
            ],
            "allow_headers": [
                "Content-Type",
                "Authorization",
            ],
            "methods": [
                "GET",
                "POST",
                "PUT",
                "PATCH",
                "DELETE",
                "OPTIONS",
            ],
        }
    },
)

# Keep existing authentication and passkey setup.
init_auth(app)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("SmartMail")


# ---------------------------------------------------------
# MODEL PATHS
# ---------------------------------------------------------

PHISHING_MODEL_PATH = os.path.join(
    BASE_DIR, "src", "pages", "phishing_detector_mary.pkl"
)

CATEGORIZATION_MODEL_PATH = os.path.join(
    BASE_DIR, "src", "pages", "email_categorization_model.pkl"
)

phishing_bundle = None
categorization_bundle = None

_POC4_CACHE = {}
_POC4_REFRESHING = set()
_POC4_REFRESH_ERRORS = {}
_POC4_CACHE_LOCK = threading.RLock()
POC4_SECURITY_CLASSIFICATION_VERSION = "13"
_POC4_ACTIVE_SNAPSHOT_KEYS = {}
_POC4_PENDING_SNAPSHOTS = {}


# ---------------------------------------------------------
# POC2 MODEL STATUS
# ---------------------------------------------------------

# Load and validate the exact selected POC2 model once at
# backend startup. The adapter checks its SHA-256 hash.
# This does not train or modify the model.

poc2_model_loaded = False
poc2_model_error = None

try:
    load_selected_model()
    poc2_model_loaded = True
    logger.info(
        "POC2: Exact selected Spam/Ham model loaded and validated."
    )

except POC2ModelError as exc:
    poc2_model_error = str(exc)
    logger.exception(
        "POC2: Selected model could not be loaded or validated."
    )


# ---------------------------------------------------------
# MODEL LOADER
# ---------------------------------------------------------

def load_model(path):
    if not os.path.isfile(path):
        logger.warning("Model file not found: %s", path)
        return None

    try:
        bundle = joblib.load(path)
        logger.info("Loaded model: %s", path)
        return bundle

    except Exception:
        logger.exception("Could not load model: %s", path)
        return None
phishing_bundle = load_model(PHISHING_MODEL_PATH)
categorization_bundle = load_model(CATEGORIZATION_MODEL_PATH)

poc4_hybrid_loaded = False
try:
    load_model_c_artifact()
    poc4_hybrid_loaded = True
    logger.info("POC4: Twelve-category Model C hybrid classifier loaded.")
except Exception:
    logger.exception("POC4: Twelve-category Model C classifier unavailable.")

# ---------------------------------------------------------
# COMMON HELPERS
# ---------------------------------------------------------

def clean_text(value):
    value = str(value or "")
    value = re.sub(r"<[^>]+>", " ", value)
    value = re.sub(r"\s+", " ", value)
    return value.strip()


def error_response(message, status=500):
    return jsonify({
        "success": False,
        "error": message,
    }), status


def get_request_text(data, *keys):
    for key in keys:
        value = data.get(key)

        if value is not None and str(value).strip():
            return str(value).strip()

    return ""


def get_request_value(data, *keys):
    """Return the first non-empty supplied value without coercion."""
    for key in keys:
        value = data.get(key)

        if value is None:
            continue

        if isinstance(value, str):
            if value.strip():
                return value

        else:
            # Let the POC2 adapter reject invalid non-text values.
            return value

    return ""


# ---------------------------------------------------------
# ---------------------------------------------------------
# PERSISTENT, USER-SCOPED THREAT HISTORY
# ---------------------------------------------------------

THREAT_HISTORY_DB = os.path.join(BASE_DIR, "auth_users.sqlite3")


def history_connection():
    if using_postgres():
        return shared_auth_connection()
    conn = sqlite3.connect(THREAT_HISTORY_DB)
    conn.row_factory = sqlite3.Row

    # Preserve the original table and its existing records.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS threat_scan_history (
            email_id TEXT PRIMARY KEY,
            threat_json TEXT,
            scanned INTEGER NOT NULL DEFAULT 1,
            scanned_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # New account-scoped table.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS user_threat_scan_history (
            user_id TEXT NOT NULL,
            email_id TEXT NOT NULL,
            threat_json TEXT,
            scanned INTEGER NOT NULL DEFAULT 1,
            scanned_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (user_id, email_id)
        )
    """)

    return conn


@app.route("/api/threat-history", methods=["GET"])
def get_threat_history():
    user_id = authenticated_mail_user()
    if not user_id:
        return error_response("Please sign in to SmartMail.", 401)

    try:
        with history_connection() as conn:
            rows = conn.execute("""
                SELECT email_id, threat_json
                FROM user_threat_scan_history
                WHERE user_id = ?
                ORDER BY scanned_at DESC
            """, (user_id,)).fetchall()

        threats = []
        scanned_ids = []

        for row in rows:
            scanned_ids.append(str(row["email_id"]))
            if row["threat_json"]:
                try:
                    threats.append(json.loads(row["threat_json"]))
                except (TypeError, json.JSONDecodeError):
                    logger.warning("Invalid saved threat JSON.")

        return jsonify({
            "success": True,
            "threats": threats,
            "scanned_ids": scanned_ids,
        })

    except Exception:
        logger.exception("Threat history read failed")
        return error_response("Could not load threat scan history")


@app.route("/api/threat-history", methods=["POST"])
def save_threat_history():
    user_id = authenticated_mail_user()
    if not user_id:
        return error_response("Please sign in to SmartMail.", 401)

    try:
        data = request.get_json(silent=True)

        if not isinstance(data, dict):
            return error_response("Request body must be a JSON object.", 400)

        email_id = str(data.get("email_id") or "").strip()
        if not email_id:
            return error_response("email_id is required.", 400)

        threat = data.get("threat")
        if threat is not None and not isinstance(threat, dict):
            return error_response("threat must be an object or null.", 400)

        required = {
            "id", "sender", "subject", "type", "email",
            "category", "reason", "body", "time",
            "spamPrediction", "phishingPrediction",
        }

        if threat is not None and not required.issubset(threat):
            return error_response(
                "Threat record is missing required fields.", 400
            )

        if threat is not None and str(threat.get("type", "")).upper() not in {
            "SPAM", "PHISHING"
        }:
            return error_response(
                "Threat type must be SPAM or PHISHING.", 400
            )

        # Never persist the original email body.
        safe_threat = None
        if threat is not None:
            safe_threat = dict(threat)
            safe_threat["body"] = ""

        encoded = (
            json.dumps(safe_threat, ensure_ascii=False)
            if safe_threat is not None else None
        )

        with history_connection() as conn:
            conn.execute("""
                INSERT INTO user_threat_scan_history (
                    user_id, email_id, threat_json, scanned, scanned_at
                )
                VALUES (?, ?, ?, 1, ?)
                ON CONFLICT(user_id, email_id) DO UPDATE SET
                    threat_json = excluded.threat_json,
                    scanned = 1,
                    scanned_at = excluded.scanned_at
            """, (
                user_id,
                email_id,
                encoded,
                datetime.now(timezone.utc).isoformat(),
            ))

        return jsonify({"success": True, "email_id": email_id})

    except Exception:
        logger.exception("Threat history save failed")
        return error_response("Could not save threat scan history")



# ---------------------------------------------------------
# AUTHENTICATED USER FEEDBACK
# ---------------------------------------------------------

FEEDBACK_DB = os.path.join(BASE_DIR, "auth_users.sqlite3")
POC8_CORRECTION_VERSION = "1"
POC8_FOLDER_OVERRIDE_VERSION = "1"


def feedback_connection():
    if using_postgres():
        return shared_auth_connection()
    conn = sqlite3.connect(FEEDBACK_DB)
    conn.row_factory = sqlite3.Row

    conn.execute("""
        CREATE TABLE IF NOT EXISTS user_classification_feedback (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id TEXT NOT NULL,
            email_id TEXT NOT NULL,
            classification TEXT NOT NULL,
            feedback_type TEXT NOT NULL,
            comment TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(user_id, email_id, classification)
        )
    """)

    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_user_feedback
        ON user_classification_feedback(user_id, updated_at)
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS user_classification_corrections (
            user_id TEXT NOT NULL,
            email_id TEXT NOT NULL,
            original_classification TEXT NOT NULL,
            corrected_classification TEXT NOT NULL CHECK (corrected_classification = 'SAFE'),
            content_fingerprint TEXT NOT NULL,
            analyzer_version TEXT NOT NULL,
            correction_version TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (user_id, email_id)
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS user_classification_folder_overrides (
            user_id TEXT NOT NULL,
            email_id TEXT NOT NULL,
            original_classification TEXT NOT NULL CHECK (original_classification = 'PHISHING'),
            folder_override TEXT NOT NULL CHECK (folder_override = 'INBOX'),
            content_fingerprint TEXT NOT NULL,
            override_version TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (user_id, email_id)
        )
    """)

    return conn


def _upsert_classification_feedback(conn, user_id, email_id, classification,
                                    feedback_type, comment):
    conn.execute("""
        INSERT INTO user_classification_feedback (
            user_id, email_id, classification, feedback_type, comment,
            created_at, updated_at
        )
        VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
        ON CONFLICT(user_id, email_id, classification)
        DO UPDATE SET
            feedback_type = excluded.feedback_type,
            comment = excluded.comment,
            updated_at = CURRENT_TIMESTAMP
    """, (user_id, email_id, classification, feedback_type, comment))


@app.route("/api/feedback", methods=["POST"])
def submit_classification_feedback():
    user_id = authenticated_mail_user()
    if not user_id:
        return error_response("Please sign in to SmartMail.", 401)

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return error_response("Request body must be a JSON object.", 400)

    email_id = str(data.get("email_id") or "").strip()
    classification = str(data.get("classification") or "").strip().upper()
    feedback_type = str(data.get("feedback_type") or "").strip().upper()
    report_incorrect = data.get("report_incorrect") is True
    move_to_inbox = data.get("move_to_inbox") is True
    comment = data.get("comment", "")

    if not email_id or len(email_id) > 512:
        return error_response("A valid email_id is required.", 400)

    if classification not in {"SPAM", "PHISHING", "REVIEW"}:
        return error_response("Invalid email classification.", 400)

    if feedback_type not in {"HELPFUL", "NOT_HELPFUL"}:
        return error_response("Invalid feedback type.", 400)

    if report_incorrect and (
        feedback_type != "NOT_HELPFUL"
        or classification not in {"SPAM", "PHISHING"}
    ):
        return error_response(
            "Only a Not Helpful Spam or Phishing result can be reported for reassessment.",
            400,
        )

    if move_to_inbox and (
        feedback_type != "NOT_HELPFUL"
        or not report_incorrect
        or classification != "PHISHING"
    ):
        return error_response(
            "Moving a message to Inbox requires confirmation on a Not Helpful Phishing report.",
            400,
        )

    if not isinstance(comment, str):
        return error_response("Comment must be text.", 400)

    comment = comment.strip()
    if len(comment) > 2000:
        return error_response("Comment must be 2000 characters or fewer.", 400)

    # Verify the message belongs to the signed-in user's Gmail account.
    # The message body is never written to the feedback database.
    try:
        owned_email = fetch_email_content_for_user(user_id, email_id)
        if not owned_email:
            return error_response("Email not found in your connected Gmail account.", 404)
    except ValueError:
        return error_response("Invalid email identifier.", 400)
    except RuntimeError:
        logger.warning(
            "Feedback ownership verification temporarily unavailable for user %s.",
            user_id,
        )
        return error_response(
            "Could not verify this email right now. Please try again later.",
            503,
        )
    except Exception:
        logger.exception(
            "Feedback email ownership verification failed for user %s.",
            user_id,
        )
        return error_response(
            "Could not verify this email right now. Please try again later.",
            503,
        )

    if move_to_inbox:
        canonical_payload = _poc8_canonical_security_payload(owned_email)
        if not any(str(canonical_payload.get(key) or "").strip()
                   for key in ("subject", "sender", "body", "html_body")):
            return error_response(
                "The selected email has no readable content for reassessment.",
                422,
            )

        fingerprint = _poc8_content_fingerprint(canonical_payload)
        conn = feedback_connection()
        try:
            _upsert_classification_feedback(
                conn, user_id, email_id, classification, feedback_type, comment
            )
            conn.execute("""
                INSERT INTO user_classification_folder_overrides (
                    user_id, email_id, original_classification,
                    folder_override, content_fingerprint, override_version,
                    created_at, updated_at
                ) VALUES (?, ?, 'PHISHING', 'INBOX', ?, ?,
                          CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
                ON CONFLICT(user_id, email_id) DO UPDATE SET
                    original_classification = 'PHISHING',
                    folder_override = 'INBOX',
                    content_fingerprint = excluded.content_fingerprint,
                    override_version = excluded.override_version,
                    updated_at = CURRENT_TIMESTAMP
            """, (
                user_id, email_id, fingerprint, POC8_FOLDER_OVERRIDE_VERSION,
            ))
            conn.execute(
                "DELETE FROM user_classification_corrections WHERE user_id = ? AND email_id = ?",
                (user_id, email_id),
            )
            conn.commit()
        except Exception:
            conn.rollback()
            logger.exception(
                "Could not save the user-authorized Inbox move for user %s.",
                user_id,
            )
            return error_response("Could not save the Inbox move. Please try again.")
        finally:
            conn.close()

        return jsonify({
            "success": True,
            "message": "Moved to Inbox by user. The Phishing classification and security warning remain.",
            "email_id": email_id,
            "classification": classification,
            "feedback_type": feedback_type,
            "correction": {
                "status": "MOVED_TO_INBOX_BY_USER",
                "applied": True,
                "email_id": email_id,
                "classification": "Phishing",
                "folder_override": "INBOX",
                "message": "Moved to Inbox by user. The Phishing classification and security warning remain.",
            },
        })

    correction_result = None
    if report_incorrect:
        canonical_payload = _poc8_canonical_security_payload(owned_email)
        if not any(str(canonical_payload.get(key) or "").strip()
                   for key in ("subject", "sender", "body", "html_body")):
            return error_response(
                "The selected email has no readable content for reassessment.",
                422,
            )

        try:
            analysis = analyze_email(canonical_payload)
            fresh_classification = str(
                analysis.get("classification") or ""
            ).strip().upper() if isinstance(analysis, dict) else ""
            if fresh_classification == "SAFE":
                fingerprint = _poc8_content_fingerprint(canonical_payload)
                conn = feedback_connection()
                try:
                    conn.execute("""
                        INSERT INTO user_classification_corrections (
                            user_id, email_id, original_classification,
                            corrected_classification, content_fingerprint,
                            analyzer_version, correction_version,
                            created_at, updated_at
                        ) VALUES (?, ?, ?, 'SAFE', ?, ?, ?,
                                  CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
                        ON CONFLICT(user_id, email_id) DO UPDATE SET
                            original_classification = excluded.original_classification,
                            corrected_classification = 'SAFE',
                            content_fingerprint = excluded.content_fingerprint,
                            analyzer_version = excluded.analyzer_version,
                            correction_version = excluded.correction_version,
                            updated_at = CURRENT_TIMESTAMP
                    """, (
                        user_id,
                        email_id,
                        classification,
                        fingerprint,
                        POC4_SECURITY_CLASSIFICATION_VERSION,
                        POC8_CORRECTION_VERSION,
                    ))
                    conn.execute(
                        "DELETE FROM user_classification_folder_overrides WHERE user_id = ? AND email_id = ?",
                        (user_id, email_id),
                    )
                    conn.commit()
                finally:
                    conn.close()
                correction_result = {
                    "status": "CORRECTED_SAFE",
                    "applied": True,
                    "email_id": email_id,
                    "classification": "Safe",
                    "classification_version": POC4_SECURITY_CLASSIFICATION_VERSION,
                    "message": "The combined security analysis reassessed this email as Safe.",
                }
            else:
                # A newer non-Safe result invalidates any previously stored
                # correction for this exact user/message pair.
                conn = feedback_connection()
                try:
                    conn.execute(
                        "DELETE FROM user_classification_corrections WHERE user_id = ? AND email_id = ?",
                        (user_id, email_id),
                    )
                    conn.commit()
                finally:
                    conn.close()
                correction_result = {
                    "status": "SECURITY_CLASSIFICATION_RETAINED",
                    "applied": False,
                    "classification": fresh_classification.title()
                    if fresh_classification in {"SPAM", "PHISHING", "REVIEW"}
                    else "Pending",
                    "message": (
                        "The combined analysis still identifies a security concern. "
                        "The existing classification was retained."
                    ),
                }
        except Exception as exc:
            # Keep diagnostics free of message content, addresses, or IDs.
            logger.warning(
                "POC8 targeted reassessment unavailable (error_type=%s).",
                type(exc).__name__,
            )
            correction_result = {
                "status": "REASSESSMENT_FAILED",
                "applied": False,
                "classification": classification.title(),
                "message": (
                    "Feedback was saved, but reassessment was unavailable. "
                    "The existing classification was retained."
                ),
            }
    try:
        conn = feedback_connection()
        try:
            _upsert_classification_feedback(
                conn, user_id, email_id, classification, feedback_type, comment
            )
            conn.commit()
        finally:
            conn.close()

        return jsonify({
            "success": True,
            "message": correction_result["message"] if correction_result else "Feedback submitted successfully.",
            "email_id": email_id,
            "classification": classification,
            "feedback_type": feedback_type,
            "correction": correction_result,
        })

    except Exception:
        logger.exception(
            "Could not save classification feedback for user %s.",
            user_id,
        )
        return error_response("Could not save feedback. Please try again.")


def _poc8_canonical_security_payload(email_data):
    """Build the same available canonical fields used by the live analyzer."""
    if not isinstance(email_data, dict):
        email_data = {}
    sender_name = str(
        email_data.get("sender_name")
        or email_data.get("display_name")
        or email_data.get("sender")
        or ""
    ).strip()
    sender_address = str(
        email_data.get("address") or email_data.get("sender_address") or ""
    ).strip()
    sender = (
        f"{sender_name} <{sender_address}>"
        if sender_address and sender_name and sender_address not in sender_name
        else sender_address or sender_name
    )
    headers = email_data.get("headers")
    return {
        "subject": str(email_data.get("subject") or ""),
        "sender": sender,
        "display_name": sender_name,
        "receiver": str(email_data.get("receiver") or email_data.get("to") or ""),
        "reply_to": str(email_data.get("reply_to") or email_data.get("replyTo") or ""),
        "body": str(
            email_data.get("bodyText")
            or email_data.get("body")
            or email_data.get("text")
            or ""
        ),
        "html_body": str(
            email_data.get("bodyHtml") or email_data.get("html_body") or ""
        ),
        "headers": headers if isinstance(headers, dict) else {},
    }


def _poc8_content_fingerprint(payload):
    fields = {
        key: payload.get(key, "")
        for key in (
            "subject", "sender", "display_name", "receiver", "reply_to",
            "body", "html_body", "headers",
        )
    }
    encoded = json.dumps(
        fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


@app.route("/api/feedback/corrections", methods=["GET"])
def get_validated_feedback_corrections():
    user_id = authenticated_mail_user()
    if not user_id:
        return error_response("Please sign in to SmartMail.", 401)

    try:
        conn = feedback_connection()
        try:
            rows = conn.execute("""
                SELECT email_id, content_fingerprint, analyzer_version,
                       correction_version
                FROM user_classification_corrections
                WHERE user_id = ? AND corrected_classification = 'SAFE'
            """, (user_id,)).fetchall()
            folder_rows = conn.execute("""
                SELECT email_id, original_classification, content_fingerprint,
                       override_version
                FROM user_classification_folder_overrides
                WHERE user_id = ? AND folder_override = 'INBOX'
            """, (user_id,)).fetchall()
        finally:
            conn.close()

        eligible = [
            row for row in rows
            if row["analyzer_version"] == POC4_SECURITY_CLASSIFICATION_VERSION
            and row["correction_version"] == POC8_CORRECTION_VERSION
        ]
        eligible_folder_overrides = [
            row for row in folder_rows
            if row["override_version"] == POC8_FOLDER_OVERRIDE_VERSION
            and row["original_classification"] == "PHISHING"
        ]
        cached_email_ids = list(dict.fromkeys(
            [row["email_id"] for row in eligible]
            + [row["email_id"] for row in eligible_folder_overrides]
        ))
        cached_bodies = _load_email_body_cache(
            user_id, cached_email_ids
        )
        missing_validation_bodies = [
            email_id for email_id in cached_email_ids
            if email_id not in cached_bodies
        ]
        body_continuation_progress = None
        if missing_validation_bodies:
            # Reuse the account-scoped, paced body continuation coordinator.
            # Never perform one-off Gmail retrievals while serving this list.
            try:
                body_continuation_progress = ensure_gmail_body_fetch_for_user(user_id)
            except Exception as exc:
                logger.warning(
                    "Could not resume account-scoped body continuation for saved POC8 validation (failure=%s).",
                    type(exc).__name__,
                )

        corrections = []
        for row in eligible:
            email_data = cached_bodies.get(row["email_id"])
            if not email_data:
                continue
            payload = _poc8_canonical_security_payload(email_data)
            if _poc8_content_fingerprint(payload) != row["content_fingerprint"]:
                continue
            corrections.append({
                "email_id": row["email_id"],
                "classification": "Safe",
                "classification_version": row["analyzer_version"],
            })
        folder_overrides = []
        for row in eligible_folder_overrides:
            email_data = cached_bodies.get(row["email_id"])
            if not email_data:
                continue
            payload = _poc8_canonical_security_payload(email_data)
            if _poc8_content_fingerprint(payload) != row["content_fingerprint"]:
                continue
            folder_overrides.append({
                "email_id": row["email_id"],
                "folder_override": "INBOX",
                "original_classification": "Phishing",
            })
        return jsonify({
            "success": True,
            "corrections": corrections,
            "folder_overrides": folder_overrides,
            "validation_pending": bool(
                missing_validation_bodies
                and body_continuation_progress
                and int(body_continuation_progress.get("missing_body_count", 0)) > 0
            ),
            "validation_unavailable": bool(
                missing_validation_bodies
                and (
                    not body_continuation_progress
                    or int(body_continuation_progress.get("missing_body_count", 0)) <= 0
                )
            ),
        })
    except Exception:
        logger.exception("Could not load validated POC8 corrections for the signed-in user.")
        return error_response("Could not load saved corrections right now.", 503)

# COMPOSE EMAIL AND PERSISTENT DRAFTS
# ---------------------------------------------------------

MAIL_STORAGE_DB = os.path.join(
    BASE_DIR, "smartmail_mail.sqlite3"
)


def mail_connection():
    if using_postgres():
        return shared_mail_connection()
    conn = sqlite3.connect(MAIL_STORAGE_DB)
    conn.row_factory = sqlite3.Row

    conn.execute("""
        CREATE TABLE IF NOT EXISTS mail_drafts (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            recipient TEXT NOT NULL DEFAULT '',
            subject TEXT NOT NULL DEFAULT '',
            body TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL
        )
    """)

    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_mail_drafts_user
        ON mail_drafts(user_id)
    """)

    return conn


# Supports both dictionary and sqlite3.Row user objects.

def authenticated_mail_user():
    try:
        user = get_current_user()

        if not user:
            return None

        if isinstance(user, dict):
            user_id = user.get("user_id")
        else:
            user_id = user["user_id"]

        if user_id is None:
            return None

        return str(user_id)

    except Exception:
        logger.exception("Could not verify current mail user")
        return None



register_gmail_oauth_routes(
    app,
    authenticated_mail_user,
)


@app.route("/api/security/analyze", methods=["POST"])
def analyze_combined_email():
    if not authenticated_mail_user():
        return jsonify({
            "success": False,
            "error": "Authentication required."
        }), 401

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({
            "success": False,
            "error": "Request body must be a JSON object."
        }), 400

    if not any(str(data.get(key) or "").strip()
               for key in ("subject", "sender", "body", "html_body")):
        return jsonify({
            "success": False,
            "error": "Provide an email subject, sender, or body."
        }), 400

    try:
        result = analyze_email(data)
        return jsonify({
            "success": True,
            "result": result
        }), 200
    except Exception:
        app.logger.exception("Combined email analysis failed")
        return jsonify({
            "success": False,
            "error": "Combined email analysis failed."
        }), 500


def valid_email_address(address):
    address = str(address or "").strip()

    if not address or len(address) > 254:
        return False

    parsed_name, parsed_address = parseaddr(address)

    if parsed_address != address:
        return False

    return bool(
        re.fullmatch(
            r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
            r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}"
            r"[A-Za-z0-9])?"
            r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}"
            r"[A-Za-z0-9])?)+",
            address,
        )
    )


@app.route("/api/mail/account", methods=["GET"])
def get_mail_account():
    user_id = authenticated_mail_user()
    if not user_id:
        return error_response("Please sign in to PhishSense.", 401)

    status = get_gmail_status(user_id)
    if status.get("reauthorization_required"):
        return error_response("Gmail authorization expired. Reconnect Gmail to continue.", 401)
    if not status.get("connected"):
        return error_response("Connect Gmail before sending email.", 409)

    return jsonify({
        "success": True,
        "connected": True,
        "from": status.get("gmail_address"),
    })


@app.route("/api/mail/drafts", methods=["GET"])
def get_mail_drafts():
    user_id = authenticated_mail_user()

    if not user_id:
        return error_response(
            "Please sign in to SmartMail.",
            401,
        )

    try:
        with mail_connection() as conn:
            rows = conn.execute("""
                SELECT id, recipient, subject, body, updated_at
                FROM mail_drafts
                WHERE user_id = ?
                ORDER BY updated_at DESC
            """, (user_id,)).fetchall()

        drafts = [
            {
                "id": row["id"],
                "recipient": row["recipient"],
                "subject": row["subject"],
                "body": row["body"],
                "updated_at": row["updated_at"],
            }
            for row in rows
        ]

        return jsonify({
            "success": True,
            "drafts": drafts,
        })

    except Exception:
        logger.exception("Could not load mail drafts")
        return error_response("Could not load drafts")


@app.route("/api/mail/drafts", methods=["POST"])
def save_mail_draft():
    user_id = authenticated_mail_user()

    if not user_id:
        return error_response(
            "Please sign in to SmartMail.",
            401,
        )

    try:
        data = request.get_json(silent=True)

        if not isinstance(data, dict):
            return error_response(
                "Request body must be a JSON object.",
                400,
            )

        draft_id = str(data.get("id") or "").strip()
        recipient = str(data.get("recipient") or "").strip()
        subject = str(data.get("subject") or "")
        body = str(data.get("body") or "")

        if len(recipient) > 254:
            return error_response(
                "Recipient address is too long.",
                400,
            )

        if len(subject) > 998:
            return error_response(
                "Subject is too long.",
                400,
            )

        if len(body) > 1000000:
            return error_response(
                "Message is too large.",
                400,
            )

        if not draft_id:
            draft_id = str(uuid.uuid4())

        updated_at = datetime.now(
            timezone.utc
        ).isoformat()

        with mail_connection() as conn:
            existing = conn.execute("""
                SELECT id
                FROM mail_drafts
                WHERE id = ? AND user_id = ?
            """, (draft_id, user_id)).fetchone()

            if existing:
                conn.execute("""
                    UPDATE mail_drafts
                    SET recipient = ?,
                        subject = ?,
                        body = ?,
                        updated_at = ?
                    WHERE id = ? AND user_id = ?
                """, (
                    recipient,
                    subject,
                    body,
                    updated_at,
                    draft_id,
                    user_id,
                ))

            else:
                draft_id = str(uuid.uuid4())

                conn.execute("""
                    INSERT INTO mail_drafts (
                        id,
                        user_id,
                        recipient,
                        subject,
                        body,
                        updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                """, (
                    draft_id,
                    user_id,
                    recipient,
                    subject,
                    body,
                    updated_at,
                ))

        return jsonify({
            "success": True,
            "message": "Draft saved successfully.",
            "draft": {
                "id": draft_id,
                "recipient": recipient,
                "subject": subject,
                "body": body,
                "updated_at": updated_at,
            },
        })

    except Exception:
        logger.exception("Could not save mail draft")
        return error_response("Could not save draft")


@app.route("/api/mail/drafts/<draft_id>", methods=["DELETE"])
def delete_mail_draft(draft_id):
    user_id = authenticated_mail_user()

    if not user_id:
        return error_response(
            "Please sign in to SmartMail.",
            401,
        )

    try:
        with mail_connection() as conn:
            cursor = conn.execute("""
                DELETE FROM mail_drafts
                WHERE id = ? AND user_id = ?
            """, (draft_id, user_id))

        if cursor.rowcount == 0:
            return error_response(
                "Draft not found.",
                404,
            )

        return jsonify({
            "success": True,
            "message": "Draft deleted successfully.",
        })

    except Exception:
        logger.exception("Could not delete mail draft")
        return error_response("Could not delete draft")


@app.route("/api/mail/send", methods=["POST"])
def send_mail():
    user_id = authenticated_mail_user()
    if not user_id:
        return error_response("Please sign in to PhishSense.", 401)

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return error_response("Request body must be a JSON object.", 400)

    recipient = str(data.get("recipient") or "").strip()
    subject = str(data.get("subject") or "").strip()
    body = str(data.get("body") or "")
    draft_id = str(data.get("draft_id") or "").strip()

    if not valid_email_address(recipient):
        return error_response("Enter a valid recipient email address.", 400)
    if not subject:
        return error_response("Enter an email subject.", 400)
    if not body.strip():
        return error_response("Enter a message before sending.", 400)
    if len(subject) > 998 or len(body) > 1000000:
        return error_response("Email content exceeds the allowed size.", 400)

    try:
        send_gmail_message_for_user(
            user_id=user_id,
            to=recipient,
            subject=subject,
            body=body,
        )
    except GmailConnectionMissingError:
        return error_response("Connect Gmail before sending email.", 409)
    except GmailReauthorizationRequiredError:
        return error_response("Gmail authorization expired or is unavailable. Reconnect Gmail.", 401)
    except Exception:
        logger.exception("Gmail API send failed for authenticated user %s.", user_id)
        return error_response("Gmail could not send the email. Please try again.", 502)

    draft_deleted = True
    if draft_id:
        try:
            with mail_connection() as conn:
                conn.execute("""
                    DELETE FROM mail_drafts
                    WHERE id = ? AND user_id = ?
                """, (draft_id, user_id))
        except Exception:
            # Sending already succeeded; do not tell the user it failed and
            # invite a duplicate retry. The draft remains available for cleanup.
            draft_deleted = False
            logger.exception("Sent email but could not remove its user-scoped draft for user %s.", user_id)

    return jsonify({
        "success": True,
        "message": "Email sent successfully through the connected Gmail account.",
        "draft_deleted": draft_deleted,
    })


# ---------------------------------------------------------
# HOME AND HEALTH
# ---------------------------------------------------------

@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "success": True,
        "message": "SmartMail Security API is running",
        "pocs": [
            "POC 1 - Email Read and Unread",
            "POC 2 - Spam and Ham Detection",
            "POC 3 - Phishing Detection",
            "POC 4 - Email Categorization",
            "POC 6 - Email Flooding Detection",
        ],
    })


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({
        "success": True,
        "backend": "running",
        "poc2_model_loaded": poc2_model_loaded,
        "poc3_model_loaded": phishing_bundle is not None,
        "poc4_model_loaded": poc4_hybrid_loaded,
        "poc6_available": callable(analyze_email_flooding),
    })


# ---------------------------------------------------------
# POC 1 - LIVE GMAIL EMAIL READ AND UNREAD
# Uses the Gmail account connected by the currently signed-in SmartMail user.


@app.route("/api/poc1/emails", methods=["GET"])
def get_poc1_emails():
    user_id = authenticated_mail_user()

    if not user_id:
        return error_response("Please sign in to SmartMail.", 401)

    try:
        logger.info("POC1: Fetching inbox for authenticated Gmail user.")

        since_version_value = request.args.get("since_version")
        since_version = None
        if since_version_value is not None:
            try:
                since_version = max(0, int(since_version_value))
            except (TypeError, ValueError):
                return error_response("Invalid inbox metadata cursor.", 400)

        live_emails = fetch_read_unread_emails_for_user(
            user_id,
            start_background=since_version is None,
        )

        if not isinstance(live_emails, list):
            raise RuntimeError("Gmail retrieval returned an invalid email list.")

        progress = get_gmail_metadata_progress_for_user(user_id)
        try:
            body_progress = ensure_gmail_body_fetch_for_user(user_id)
        except Exception:
            logger.warning("Could not ensure account-scoped Gmail body continuation.")
            body_progress = get_gmail_body_fetch_progress_for_user(user_id)
        incremental_reset_required = False
        if since_version is not None:
            updates, current_version, incremental_reset_required = (
                get_gmail_metadata_updates_for_user(user_id, since_version)
            )
            progress["version"] = current_version
            if not incremental_reset_required:
                live_emails = updates
            else:
                live_emails = get_cached_gmail_inbox_for_user(user_id)
            if progress.get("status") == "checking" and not progress.get("background_active"):
                # Recover after a process restart while the browser is polling.
                _start_gmail_background_refresh(user_id)
                progress = get_gmail_metadata_progress_for_user(user_id)
        else:
            # The initial fetch may have started a background worker before
            # this response is serialized. Return the newest cache snapshot.
            progress = get_gmail_metadata_progress_for_user(user_id)
            live_emails = get_cached_gmail_inbox_for_user(user_id)

        emails = []

        for item in live_emails:
            if not isinstance(item, dict):
                continue

            email_id = str(
                item.get("id") or item.get("email_id") or ""
            ).strip()

            if not email_id:
                continue

            sender_address = str(item.get("address") or "").strip()
            sender_name = str(item.get("sender") or "").strip()

            read_status = str(
                item.get("readStatus")
                or item.get("read_status")
                or ("Unread" if item.get("unread") else "Read")
            )

            emails.append({
                "id": email_id,
                "email_id": email_id,
                "sender": sender_address or sender_name or "Unknown sender",
                "sender_name": sender_name,
                "address": sender_address,
                "subject": str(item.get("subject") or "(No subject)"),
                "preview": str(
                    item.get("preview")
                    or "Open email to view its message preview."
                ),
                "time": str(item.get("time") or ""),
                "read_status": read_status,
                "unread": bool(
                    item.get("unread", read_status.lower() == "unread")
                ),
            })

        logger.info("POC1: Retrieved %s Gmail emails.", len(emails))

        return jsonify({
            "success": True,
            "poc": "POC 1 - Email Read and Unread",
            "source": "gmail_api_oauth",
            "count": len(emails),
            "emails": emails,
            "total_inbox_count": progress.get("total_count"),
            "metadata_fetched_count": progress.get("fetched_count", len(emails)),
            "metadata_pending_count": progress.get("pending_count"),
            "metadata_failed_count": progress.get("failed_count", 0),
            "metadata_status": progress.get("status", "checking"),
            "metadata_failure_code": progress.get("failure_code"),
            "metadata_termination_reason": progress.get("termination_reason"),
            "metadata_version": progress.get("version", 0),
            "metadata_background_active": progress.get("background_active", False),
            "metadata_reset_required": incremental_reset_required,
            "metadata_progress": {
                "total_count": progress.get("total_count"),
                "fetched_count": progress.get("fetched_count", len(emails)),
                "pending_count": progress.get("pending_count"),
                "failed_count": progress.get("failed_count", 0),
                "status": progress.get("status", "checking"),
                "failure_code": progress.get("failure_code"),
                "termination_reason": progress.get("termination_reason"),
                "version": progress.get("version", 0),
                "background_active": progress.get("background_active", False),
            },
            "body_progress": body_progress,
        })

    except Exception:
        logger.exception("POC1 OAuth Gmail inbox retrieval failed")
        return error_response(
            "Could not retrieve emails. Check that your Gmail account is connected.",
            503,
        )


@app.route("/api/poc1/emails/body-progress", methods=["GET"])
def get_poc1_email_body_progress():
    user_id = authenticated_mail_user()
    if not user_id:
        return error_response("Please sign in to SmartMail.", 401)
    try:
        progress = ensure_gmail_body_fetch_for_user(user_id)
        return jsonify({"success": True, "body_progress": progress})
    except Exception:
        logger.warning("Could not read account-scoped Gmail body progress.")
        return error_response("Gmail body retrieval status is temporarily unavailable.", 503)


@app.route("/api/poc1/emails/body-retry", methods=["POST"])
def retry_poc1_email_body_fetch():
    user_id = authenticated_mail_user()
    if not user_id:
        return error_response("Please sign in to SmartMail.", 401)
    try:
        progress = retry_gmail_body_fetch_for_user(user_id)
        return jsonify({"success": True, "body_progress": progress})
    except Exception:
        logger.warning("Could not queue account-scoped Gmail body retry.")
        return error_response("Gmail body retry could not be queued.", 503)


@app.route("/api/poc1/emails/batch-bodies", methods=["POST"])
def get_poc1_email_bodies_batch():
    user_id = authenticated_mail_user()

    if not user_id:
        return error_response("Please sign in to SmartMail.", 401)

    try:
        payload = request.get_json(silent=True) or {}
        requested_ids = payload.get("uids", payload.get("ids", []))

        if not isinstance(requested_ids, list):
            return error_response("Email IDs must be provided as a list.", 400)

        email_ids = list(dict.fromkeys(
            str(value).strip()
            for value in requested_ids
            if value is not None and str(value).strip()
        ))

        if not email_ids:
            return error_response("No valid email IDs supplied.", 400)

        if len(email_ids) > 200:
            return error_response("Too many email IDs supplied. Maximum is 200.", 400)

        cache_only = payload.get("cache_only") is True
        bodies = (
            _load_email_body_cache(user_id, email_ids)
            if cache_only
            else fetch_email_bodies_for_user(user_id, email_ids)
        )

        if not isinstance(bodies, dict):
            raise RuntimeError("Gmail batch body retrieval returned invalid data.")
        body_progress = ensure_gmail_body_fetch_for_user(user_id)

        return jsonify({
            "success": True,
            "count": len(bodies),
            "requested_count": len(email_ids),
            "pending_count": max(0, len(set(email_ids) - set(bodies))),
            "retry_after_seconds": (
                get_gmail_quota_retry_after_seconds_for_user(user_id)
                or (5 if len(bodies) < len(email_ids) else 0)
            ),
            "body_progress": body_progress,
            "bodies": bodies,
        })

    except Exception:
        logger.exception("POC1 OAuth Gmail batch body retrieval failed")
        return error_response("Could not retrieve email bodies.", 503)


@app.route("/api/poc1/emails/<email_id>", methods=["GET"])
def get_poc1_email_content(email_id):
    user_id = authenticated_mail_user()

    if not user_id:
        return error_response("Please sign in to SmartMail.", 401)

    try:
        email_data = fetch_email_content_for_user(user_id, email_id)

        if not email_data:
            return error_response("Email not found.", 404)

        return jsonify({
            "success": True,
            "poc": "POC 1 - Email Read and Unread",
            "email": email_data,
        })

    except Exception:
        logger.exception("POC1 OAuth Gmail email detail fetch failed")
        return error_response("Could not fetch the selected email.", 503)


# POC 2 - SELECTED FROZEN SPAM/HAM MODEL
# ---------------------------------------------------------

@app.route("/api/poc2/detect", methods=["POST"])
def detect_spam_ham():
    try:
        if not poc2_model_loaded:
            return jsonify({
                "success": False,
                "error": (
                    "The selected POC2 Spam/Ham model is unavailable. "
                    "Check the model file and SHA-256 validation."
                ),
                "result": unavailable_poc2_result(),
            }), 503

        data = request.get_json(silent=True)

        if not isinstance(data, dict):
            return error_response(
                "Request body must be a JSON object.",
                400,
            )

        subject = get_request_value(
            data,
            "subject",
        )

        body = get_request_value(
            data,
            "body",
            "email",
            "text",
            "content",
        )

        sender = get_request_value(
            data,
            "sender",
            "address",
            "from",
        )

        receiver = get_request_value(
            data,
            "receiver",
            "to",
            "receiver_email",
        )

        headers = data.get("headers") or {}
        if not isinstance(headers, dict):
            return error_response("Headers must be a JSON object.", 400)
        if len(headers) > 30:
            return error_response("Too many email headers.", 400)

        safe_headers = {}
        for name, value in headers.items():
            if not isinstance(name, str) or not isinstance(value, str):
                return error_response("Invalid email header format.", 400)
            if len(name) > 100 or len(value) > 2048:
                return error_response("Email header is too long.", 400)
            normalized_name = name.strip().casefold()
            allowed_headers = {
                "list-id", "list-unsubscribe", "precedence", "feedback-id",
                "x-campaign", "x-campaign-id", "x-mailchimp-id",
                "x-mailgun-tag", "x-sg-id", "x-ses-message-tags"
            }
            if normalized_name in allowed_headers or normalized_name.startswith(
                ("x-campaign-", "x-mc-", "x-mailchimp-", "x-mailgun-")
            ):
                safe_headers[normalized_name] = value.strip()
        # The adapter validates input types, limits field lengths,
        # builds the exact training text layout and performs prediction.
        result = predict_poc2_email(
            subject=subject,
            body=body,
            sender=sender,
            receiver=receiver,
            headers=safe_headers,
        )

        return jsonify({
            "success": True,
            "poc": 2,
            "name": "Spam and Ham Detection",
            **result,
        })

    except ValueError as exc:
        return error_response(
            str(exc),
            400,
        )

    except POC2ModelError:
        logger.exception("POC2 selected model prediction failed")

        return jsonify({
            "success": False,
            "error": "POC2 model prediction failed.",
            "result": unavailable_poc2_result(),
        }), 503

    except Exception:
        logger.exception("POC2 Spam/Ham detection failed")
        return error_response(
            "Spam/Ham detection failed.",
            500,
        )


# ---------------------------------------------------------
# POC 3 - PHISHING DETECTION
# ---------------------------------------------------------

@app.route("/api/poc3/detect", methods=["POST"])
def detect_phishing():
    """Return POC3 model evidence and the shared final security route.

    The raw POC3 prediction is retained for compatibility and diagnostics. It
    never becomes the inbox folder by itself; ``classification`` is produced
    by the same validated POC2/POC3 Security-Priority Gate used by
    /api/security/analyze.
    """
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return error_response("Request body must be a JSON object.", 400)
    if not any(str(data.get(key) or "").strip()
               for key in ("subject", "sender", "body", "html_body")):
        return error_response(
            "Provide an email subject, sender, or body.", 400
        )

    try:
        result = analyze_email(data)
        phishing = (result.get("ml") or {}).get("phishing") or {}
        raw_prediction = str(
            phishing.get("raw_prediction") or phishing.get("prediction") or "unavailable"
        ).casefold()
        if raw_prediction not in {"phishing", "legitimate"}:
            return error_response("Validated POC3 model is unavailable.", 503)

        model_bundle, model_error = load_security_model("phishing_detector_mary.pkl")
        if not model_bundle:
            logger.error("Validated POC3 model unavailable: %s", model_error)
            return error_response("Validated POC3 model is unavailable.", 503)

        prediction = int(raw_prediction == "phishing")
        label = "Phishing" if prediction else "Safe"
        final_classification = str(result.get("classification") or "Pending")
        if final_classification not in {"Safe", "Spam", "Phishing", "Review"}:
            final_classification = "Pending"

        routing_reason = str(result.get("routing_reason_code") or "")
        routing_explanation = str(result.get("routing_explanation") or "")
        rules = result.get("poc3_rules") if isinstance(result.get("poc3_rules"), list) else []
        review_required = final_classification == "Review"
        review_reasons = [routing_explanation] if review_required and routing_explanation else []
        score = phishing.get("decision_score")
        try:
            score = float(score) if score is not None else None
        except (TypeError, ValueError):
            score = None

        return jsonify({
            "success": True,
            "poc": 3,
            "prediction": prediction,
            "label": label,
            "confidence": None,
            "decision_score": score,
            "decision_threshold": float(model_bundle.get("decision_threshold", 0.0)),
            "shadow_candidate": None,
            "review_required": review_required,
            "review_reasons": review_reasons,
            "financial_context": bool(
                (result.get("poc3_security") or {}).get("transaction_review_applied")
            ),
            "rule_applied": rules[0].get("id") if rules else None,
            "classification": final_classification,
            "final_classification": final_classification,
            "inbox_tab": result.get("inbox_tab"),
            "routing_reason_code": routing_reason,
            "routing_explanation": routing_explanation,
            "poc3_rules": rules,
            "poc3_security": result.get("poc3_security"),
        })
    except Exception:
        logger.exception("POC3 combined detection failed")
        return error_response("Phishing detection failed.", 500)


# POC 4 - EMAIL CATEGORIZATION HELPER
# ---------------------------------------------------------

def categorize_with_bundle(subject, body):
    if not poc4_hybrid_loaded:
        raise RuntimeError(
            "The twelve-category POC4 Model C classifier is unavailable."
        )

    return categorize_poc4_hybrid(subject, body)


def _select_safe_poc4_inputs(raw_emails):
    if not isinstance(raw_emails, list):
        raise ValueError("The Safe-classified email list is required.")

    selected = []
    seen_ids = set()
    deferred_count = 0
    skipped_count = 0

    for item in raw_emails:
        if not isinstance(item, dict):
            skipped_count += 1
            continue

        classification = str(
            item.get("final_classification")
            or item.get("classification")
            or ""
        ).strip()
        classification_version = str(
            item.get("classification_version")
            or item.get("classificationVersion")
            or ""
        ).strip()

        if (
            classification != "Safe"
            or classification_version != POC4_SECURITY_CLASSIFICATION_VERSION
            or item.get("manualSafeOverride") is True
            or item.get("manual_safe_override") is True
        ):
            deferred_count += 1
            continue

        email_id = str(item.get("id") or item.get("email_id") or "").strip()
        if not email_id or email_id in seen_ids:
            skipped_count += 1
            continue

        seen_ids.add(email_id)
        subject = str(item.get("subject") or "(No subject)")
        preview = str(item.get("preview") or "")
        body = str(item.get("body") or item.get("body_text") or "")
        sender = str(item.get("sender") or "")
        address = str(item.get("address") or "")
        sender_name = str(item.get("sender_name") or item.get("display_name") or "")
        read_status = str(
            item.get("read_status")
            or item.get("readStatus")
            or ("Unread" if item.get("unread") else "Read")
        )

        selected.append({
            "id": email_id,
            "email_id": email_id,
            "final_classification": "Safe",
            "classification_version": POC4_SECURITY_CLASSIFICATION_VERSION,
            "sender": sender or address or sender_name or "Unknown sender",
            "sender_name": sender_name,
            "address": address,
            "subject": subject,
            "preview": preview,
            "body": body,
            "time": str(item.get("time") or ""),
            "read_status": read_status,
            "unread": bool(item.get("unread", read_status.lower() == "unread")),
            "manualSafeOverride": item.get("manualSafeOverride") is True
            or item.get("manual_safe_override") is True,
        })

    return selected, {
        "submitted_count": len(raw_emails),
        "eligible_safe_count": len(selected),
        "deferred_count": deferred_count,
        "skipped_count": skipped_count,
    }


def _poc4_input_fingerprint(item):
    # Only fields used as categorizer input participate in reuse. No source
    # content is returned by this helper or included in the category response.
    serialized = json.dumps(
        [
            POC4_SECURITY_CLASSIFICATION_VERSION,
            str(item.get("id") or ""),
            str(item.get("subject") or ""),
            str(item.get("body") or item.get("body_text") or ""),
            str(item.get("preview") or ""),
        ],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _poc4_snapshot_key(emails):
    rows = sorted(
        [
            _poc4_input_fingerprint(item),
            str(item.get("sender") or ""),
            str(item.get("address") or ""),
            str(item.get("time") or ""),
            str(item.get("read_status") or ""),
            bool(item.get("unread")),
        ]
        for item in emails
    )
    serialized = json.dumps(
        [POC4_SECURITY_CLASSIFICATION_VERSION, rows],
        separators=(",", ":"),
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _poc4_cached_body_text(email_data):
    if not isinstance(email_data, dict):
        return ""

    full_body = ""
    for key in ("bodyText", "body", "body_text", "text", "plainText"):
        value = email_data.get(key)
        if isinstance(value, str) and value.strip():
            full_body = value.strip()
            break

    if not full_body:
        body_html = str(email_data.get("bodyHtml") or email_data.get("html_body") or "")
        if body_html.strip():
            visible = re.sub(
                r"(?is)<(script|style)\b[^>]*>.*?</\1>", " ", body_html
            )
            visible = re.sub(r"<[^>]+>", " ", visible)
            full_body = re.sub(r"\s+", " ", html.unescape(visible)).strip()

    if re.fullmatch(
        r"(?:open email to view (?:its|the) message preview|preview unavailable)\.?",
        full_body,
        re.IGNORECASE,
    ):
        return ""
    return full_body


def _hydrate_poc4_safe_inputs_from_body_cache(user_id, safe_email_inputs):
    """Replace client body/preview with this account's cached full body only."""
    body_records = _load_email_body_cache(
        str(user_id), [item["id"] for item in safe_email_inputs]
    )
    hydrated = []
    deferred_body_count = 0
    for item in safe_email_inputs:
        full_body = _poc4_cached_body_text(body_records.get(item["id"]))
        if not full_body:
            deferred_body_count += 1
        hydrated.append({**item, "body": full_body})
    return hydrated, deferred_body_count


def _build_poc4_emails(
    user_id,
    safe_email_inputs,
    reusable_cache=None,
    *,
    eligibility=None,
    body_cache_prepared=False,
):
    if not poc4_hybrid_loaded:
        raise RuntimeError("Email categorization model could not be loaded.")

    if body_cache_prepared:
        safe_emails = list(safe_email_inputs)
        summary = dict(eligibility or {})
    else:
        safe_emails, summary = _select_safe_poc4_inputs(safe_email_inputs)
        safe_emails, deferred_body_count = _hydrate_poc4_safe_inputs_from_body_cache(
            user_id, safe_emails
        )
        summary["deferred_body_count"] = deferred_body_count
        summary["deferred_count"] = summary.get("deferred_count", 0) + deferred_body_count

    previous = {
        str(item.get("id")): item
        for item in (reusable_cache or {}).get("emails", [])
        if isinstance(item, dict) and item.get("id")
        and item.get("final_classification") == "Safe"
    }
    previous_fingerprints = (reusable_cache or {}).get("source_fingerprints", {})
    emails = []
    source_fingerprints = {}
    unassigned_count = 0
    failed_count = 0
    missing_content_count = 0

    for item in safe_emails:
        email_id = item["id"]
        fingerprint = _poc4_input_fingerprint(item)
        source_fingerprints[email_id] = fingerprint
        classification_body = str(item.get("body") or "").strip()
        if not classification_body:
            missing_content_count += 1
            continue

        reusable = previous.get(email_id)
        if (
            reusable is not None
            and previous_fingerprints.get(email_id) == fingerprint
        ):
            refreshed_reusable = {
                **reusable,
                "id": email_id,
                "email_id": item["email_id"],
                "final_classification": "Safe",
                "classification_version": POC4_SECURITY_CLASSIFICATION_VERSION,
                "sender": item["sender"],
                "sender_name": item["sender_name"],
                "address": item["address"],
                "subject": item["subject"],
                "preview": item["preview"],
                "time": item["time"],
                "read_status": item["read_status"],
                "unread": item["unread"],
            }
            emails.append(refreshed_reusable)
            if str(refreshed_reusable.get("status") or "").lower() == "unassigned":
                unassigned_count += 1
            continue

        subject = item["subject"]
        preview = item["preview"]

        email_data = {
            "id": email_id,
            "email_id": item["email_id"],
            "final_classification": "Safe",
            "classification_version": POC4_SECURITY_CLASSIFICATION_VERSION,
            "sender": item["sender"],
            "sender_name": item["sender_name"],
            "address": item["address"],
            "subject": subject,
            "preview": preview,
            "time": item["time"],
            "read_status": item["read_status"],
            "unread": item["unread"],
        }

        try:
            result = categorize_with_bundle(subject, classification_body)
            if not isinstance(result, dict):
                raise TypeError("Categorizer returned an invalid result.")
            email_data.update(result)
            email_data["final_classification"] = "Safe"
            email_data["classification_version"] = POC4_SECURITY_CLASSIFICATION_VERSION
            if str(result.get("status") or "").lower() == "unassigned":
                unassigned_count += 1
            emails.append(email_data)
        except Exception:
            failed_count += 1
            logger.exception(
                "POC4 categorization failed for a Safe email in user scope %s.",
                user_id,
            )

    summary.update({
        "categorized_count": len(emails) - unassigned_count,
        "unassigned_count": unassigned_count,
        "failed_count": failed_count,
        "missing_content_count": missing_content_count,
        "deferred_body_count": summary.get("deferred_body_count", 0),
        "deferred_count": summary.get("deferred_count", 0),
    })
    return emails, summary, source_fingerprints


@app.route("/api/poc4/categorize", methods=["POST"])
def categorize_one_email():
    user_id = authenticated_mail_user()
    if not user_id:
        return error_response("Authentication required.", 401)

    try:
        if not poc4_hybrid_loaded:
            return error_response(
                "Email categorization model could not be loaded.",
                503,
            )

        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return error_response("Request body must be a JSON object.", 400)

        selected, eligibility = _select_safe_poc4_inputs([data])
        if not selected:
            return jsonify({
                "success": True,
                "poc": 4,
                "status": "deferred",
                "reason": "authoritative_safe_classification_required",
                **eligibility,
            }), 200

        item, deferred_body_count = _hydrate_poc4_safe_inputs_from_body_cache(
            user_id, selected
        )
        if deferred_body_count:
            return jsonify({
                "success": True,
                "poc": 4,
                "status": "deferred",
                "reason": "full_body_not_available_in_account_cache",
                "deferred_body_count": deferred_body_count,
                **eligibility,
            }), 200

        item = item[0]
        body = item["body"]
        result = categorize_with_bundle(item["subject"], body)
        return jsonify({
            "success": True,
            "poc": 4,
            "email_id": item["id"],
            "final_classification": "Safe",
            "classification_version": POC4_SECURITY_CLASSIFICATION_VERSION,
            **result,
        }), 200

    except ValueError as exc:
        return error_response(str(exc), 400)
    except Exception:
        logger.exception("POC4 categorization failed")
        return error_response("Email categorization failed")


# ---------------------------------------------------------
# POC 4 - CATEGORIZE ONLY CURRENTLY SAFE-CLASSIFIED EMAILS
# ---------------------------------------------------------

def _refresh_poc4_cache(
    user_id, safe_email_inputs, snapshot_key, content_snapshot_key=None, eligibility=None
):
    user_id = str(user_id)
    current_inputs = safe_email_inputs
    current_key = snapshot_key
    current_content_key = content_snapshot_key or snapshot_key
    current_eligibility = dict(eligibility or {})

    while True:
        try:
            with _POC4_CACHE_LOCK:
                reusable_cache = _POC4_CACHE.get(user_id)
            emails, summary, source_fingerprints = _build_poc4_emails(
                user_id,
                current_inputs,
                reusable_cache=reusable_cache,
                eligibility=current_eligibility,
                body_cache_prepared=True,
            )
            cached = {
                "emails": emails,
                "updated_at": datetime.now(timezone.utc).isoformat(),
                "snapshot_key": current_key,
                "content_snapshot_key": current_content_key,
                "summary": summary,
                "source_fingerprints": source_fingerprints,
            }
            with _POC4_CACHE_LOCK:
                _POC4_CACHE[user_id] = cached
                _POC4_REFRESH_ERRORS.pop(user_id, None)
            logger.info(
                "POC4: Categorized %s Safe emails for user scope %s.",
                summary.get("eligible_safe_count", 0),
                user_id,
            )
        except Exception as exc:
            with _POC4_CACHE_LOCK:
                _POC4_REFRESH_ERRORS[user_id] = {
                    "message": str(exc),
                    "snapshot_key": current_key,
                }
            logger.exception("POC4 Safe-only refresh failed for user scope %s.", user_id)

        with _POC4_CACHE_LOCK:
            pending = _POC4_PENDING_SNAPSHOTS.pop(user_id, None)
            if pending is not None:
                current_inputs, current_key, current_content_key, current_eligibility = pending
                _POC4_ACTIVE_SNAPSHOT_KEYS[user_id] = (current_key, current_content_key)
                _POC4_REFRESH_ERRORS.pop(user_id, None)
                continue

            _POC4_REFRESHING.discard(user_id)
            _POC4_ACTIVE_SNAPSHOT_KEYS.pop(user_id, None)
            return


def _start_poc4_background_refresh(
    user_id, safe_email_inputs, snapshot_key, content_snapshot_key, eligibility
):
    user_id = str(user_id)
    active_key = (snapshot_key, content_snapshot_key)

    with _POC4_CACHE_LOCK:
        if user_id in _POC4_REFRESHING:
            if _POC4_ACTIVE_SNAPSHOT_KEYS.get(user_id) != active_key:
                _POC4_PENDING_SNAPSHOTS[user_id] = (
                    safe_email_inputs,
                    snapshot_key,
                    content_snapshot_key,
                    eligibility,
                )
            return

        _POC4_REFRESHING.add(user_id)
        _POC4_ACTIVE_SNAPSHOT_KEYS[user_id] = active_key
        _POC4_REFRESH_ERRORS.pop(user_id, None)

    try:
        thread = threading.Thread(
            target=_refresh_poc4_cache,
            args=(
                user_id, safe_email_inputs, snapshot_key,
                content_snapshot_key, eligibility,
            ),
            daemon=True,
        )
        thread.start()
    except Exception as exc:
        with _POC4_CACHE_LOCK:
            _POC4_REFRESHING.discard(user_id)
            _POC4_ACTIVE_SNAPSHOT_KEYS.pop(user_id, None)
            _POC4_REFRESH_ERRORS[user_id] = {
                "message": str(exc),
                "snapshot_key": snapshot_key,
            }
        logger.exception("Could not start POC4 refresh for user scope %s.", user_id)


def _poc4_cache_response(cached, is_cached):
    return {
        "success": True,
        "status": "completed",
        "processing": False,
        "poc": 4,
        "source": "safe_classified_account_cache",
        "cached": bool(is_cached),
        "count": len(cached.get("emails", [])),
        "snapshot_key": cached.get("snapshot_key"),
        "updated_at": cached.get("updated_at"),
        "summary": cached.get("summary", {}),
        "emails": cached.get("emails", []),
    }


@app.route("/api/poc4/categorize-inbox/status", methods=["GET"])
def poc4_categorization_status():
    user_id = authenticated_mail_user()

    if not user_id:
        return error_response("Please sign in to PhishSense.", 401)

    user_id = str(user_id)
    requested_snapshot = str(request.args.get("snapshot_key") or "").strip()

    with _POC4_CACHE_LOCK:
        refreshing = user_id in _POC4_REFRESHING
        cached = _POC4_CACHE.get(user_id)
        refresh_error = _POC4_REFRESH_ERRORS.get(user_id)

    if refreshing:
        return jsonify({
            "success": True,
            "status": "processing",
            "processing": True,
            "snapshot_key": requested_snapshot,
        }), 202

    if (
        isinstance(refresh_error, dict)
        and (not requested_snapshot or refresh_error.get("snapshot_key") == requested_snapshot)
    ):
        return jsonify({
            "success": False,
            "status": "failed",
            "processing": False,
            "snapshot_key": refresh_error.get("snapshot_key"),
            "error": refresh_error.get("message") or "POC4 categorization failed.",
        }), 503

    if cached is not None and (
        not requested_snapshot or cached.get("snapshot_key") == requested_snapshot
    ):
        return jsonify(_poc4_cache_response(cached, True))

    return error_response(
        "The requested Safe classification snapshot is not available.",
        409,
    )


@app.route("/api/poc4/categorize-inbox", methods=["GET", "POST"])
def categorize_gmail_inbox():
    user_id = authenticated_mail_user()

    if not user_id:
        return error_response("Please sign in to PhishSense.", 401)

    if request.method != "POST":
        return error_response(
            "Submit current Safe-classified emails to categorize.",
            400,
        )

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or not isinstance(payload.get("emails"), list):
        return error_response(
            "A current classified email snapshot is required.",
            400,
        )

    if not poc4_hybrid_loaded:
        return error_response(
            "Email categorization model could not be loaded.",
            503,
        )

    try:
        safe_emails, eligibility = _select_safe_poc4_inputs(payload["emails"])
        snapshot_key = _poc4_snapshot_key(safe_emails)
        hydrated_safe_emails, deferred_body_count = _hydrate_poc4_safe_inputs_from_body_cache(
            user_id, safe_emails
        )
        eligibility["deferred_body_count"] = deferred_body_count
        eligibility["deferred_count"] += deferred_body_count
        content_snapshot_key = _poc4_snapshot_key(hydrated_safe_emails)
    except ValueError as exc:
        return error_response(str(exc), 400)

    with _POC4_CACHE_LOCK:
        cached = _POC4_CACHE.get(str(user_id))
        refreshing = str(user_id) in _POC4_REFRESHING

    force_refresh = payload.get("force_refresh") is True
    if (
        not force_refresh
        and not refreshing
        and cached is not None
        and cached.get("snapshot_key") == snapshot_key
        and cached.get("content_snapshot_key") == content_snapshot_key
    ):
        return jsonify(_poc4_cache_response(cached, True))

    _start_poc4_background_refresh(
        str(user_id), hydrated_safe_emails, snapshot_key,
        content_snapshot_key, eligibility,
    )

    return jsonify({
        "success": True,
        "status": "processing",
        "processing": True,
        "poc": 4,
        "snapshot_key": snapshot_key,
        **eligibility,
    }), 202


# POC 6 - EMAIL FLOODING DETECTION
# ---------------------------------------------------------

@app.route("/api/poc6/detect", methods=["POST"])
def detect_email_flooding():
    try:
        data = request.get_json(silent=True)

        if not isinstance(data, dict):
            return error_response(
                "Request body must be a JSON object containing an emails list.",
                400,
            )

        emails = data.get("emails")

        if not isinstance(emails, list) or not emails:
            return error_response(
                "Provide a non-empty 'emails' list.",
                400,
            )

        if len(emails) > 2000:
            return error_response(
                "A maximum of 2000 email records can be analysed per request.",
                400,
            )

        for index, email_item in enumerate(emails, start=1):
            if not isinstance(email_item, dict):
                return error_response(
                    f"Email record {index} must be a JSON object.",
                    400,
                )

            if not str(email_item.get("sender", "")).strip():
                return error_response(
                    f"Email record {index} is missing its sender.",
                    400,
                )

            if not str(email_item.get("timestamp", "")).strip():
                return error_response(
                    f"Email record {index} is missing its timestamp.",
                    400,
                )

        results = analyze_email_flooding(emails)

        high_risk = sum(
            result["risk_level"] == "HIGH"
            for result in results
        )

        medium_risk = sum(
            result["risk_level"] == "MEDIUM"
            for result in results
        )

        low_risk = sum(
            result["risk_level"] == "LOW"
            for result in results
        )

        return jsonify({
            "success": True,
            "poc": 6,
            "name": "Email Flooding Detection",
            "emails_analysed": len(results),
            "summary": {
                "high_risk": high_risk,
                "medium_risk": medium_risk,
                "low_risk": low_risk,
            },
            "results": results,
            "action": (
                "REPORT ONLY - NO EMAIL WAS MOVED OR DELETED"
            ),
        })

    except (ValueError, TypeError) as exc:
        return error_response(
            f"Invalid POC6 email data: {str(exc)}",
            400,
        )

    except Exception:
        logger.exception("POC6 email flooding detection failed")

        return error_response(
            "Email flooding detection failed"
        )



# ---------------------------------------------------------
# POC 7 - INDEPENDENT EMAIL FLOODING ANALYSIS
# ---------------------------------------------------------

POC7_JOBS = {}
POC7_JOBS_LOCK = threading.Lock()

def _poc7_background_worker(user_id, job_id):
    try:
        live_emails = fetch_read_unread_emails_for_user(user_id)

        if not isinstance(live_emails, list):
            raise ValueError("Gmail returned an invalid inbox.")

        unique_emails = []
        seen_ids = set()
        duplicate_ids = []

        for item in live_emails:
            if not isinstance(item, dict):
                continue

            email_id = str(item.get("id") or item.get("email_id") or "").strip()
            if not email_id:
                continue
            if email_id in seen_ids:
                duplicate_ids.append(email_id)
                continue

            seen_ids.add(email_id)
            unique_emails.append((email_id, item))

        email_ids = [email_id for email_id, _ in unique_emails]
        body_results = {}
        failed_body_ids = []

        for offset in range(0, len(email_ids), 200):
            batch_ids = email_ids[offset:offset + 200]
            try:
                batch = fetch_email_bodies_for_user(user_id, batch_ids)
                if isinstance(batch, dict):
                    body_results.update(batch)
                else:
                    failed_body_ids.extend(batch_ids)
            except Exception:
                logger.exception("POC7 body retrieval failed for user %s.", user_id)
                failed_body_ids.extend(batch_ids)

        failed_body_ids = list(dict.fromkeys(failed_body_ids))
        analysis_emails = []
        unavailable_ids = []
        invalid_records = []
        preview_only_ids = []

        for email_id, item in unique_emails:
            sender = str(
                item.get("address") or item.get("sender") or item.get("sender_name") or ""
            ).strip()

            raw_time = str(item.get("time") or "").strip()

            try:
                if not raw_time:
                    raise ValueError("Missing timestamp.")

                normalized_time = raw_time[:-1] + "+00:00" if raw_time.endswith("Z") else raw_time
                timestamp = datetime.fromisoformat(normalized_time)

                if timestamp.tzinfo is None or timestamp.utcoffset() is None:
                    raise ValueError("Timestamp has no timezone offset.")
            except (ValueError, TypeError, OverflowError) as exc:
                invalid_records.append({"id": email_id, "reason": str(exc)})
                continue

            if not sender:
                invalid_records.append({"id": email_id, "reason": "Missing sender."})
                continue

            body_record = body_results.get(email_id, {})
            if not isinstance(body_record, dict):
                body_record = {}

            body = str(
                body_record.get("bodyText")
                or body_record.get("body")
                or body_record.get("text")
                or body_record.get("plainText")
                or body_record.get("content")
                or ""
            ).strip()

            if not body:
                body = str(item.get("preview") or "").strip()
                if body:
                    preview_only_ids.append(email_id)

            if not body:
                unavailable_ids.append(email_id)
                continue

            analysis_emails.append({
                "id": email_id,
                "sender": sender,
                "subject": str(item.get("subject") or ""),
                "body": body,
                "timestamp": timestamp,
            })

        results = analyze_email_flooding_poc7(
            analysis_emails,
            baseline_profiles=None,
            history_complete=False,
        )

        summary = {
            "high_risk": sum(r["risk_level"] == "HIGH" for r in results),
            "medium_risk": sum(r["risk_level"] == "MEDIUM" for r in results),
            "low_risk": sum(r["risk_level"] == "LOW" for r in results),
        }

        result_data = {
            "success": True,
            "poc": 7,
            "name": "Independent Email Flooding Analysis",
            "emails_analysed": len(results),
            "summary": summary,
            "results": results,
            "retrieval_status": {
                "requested": len(live_emails),
                "unique_messages": len(unique_emails),
                "analysed": len(results),
                "unavailable_ids": unavailable_ids,
                "failed_body_fetch_ids": failed_body_ids,
                "preview_only_ids": preview_only_ids,
                "invalid_records": invalid_records,
                "duplicate_ids": duplicate_ids,
                "partial_coverage": bool(
                    unavailable_ids or failed_body_ids or invalid_records or duplicate_ids
                ),
            },
            "action": "REPORT ONLY - NO EMAIL WAS MOVED OR DELETED",
        }

        with POC7_JOBS_LOCK:
            POC7_JOBS[job_id].update({
                "status": "completed",
                "result": result_data,
            })

    except Exception as exc:
        logger.exception("POC7 background job failed for user %s.", user_id)
        with POC7_JOBS_LOCK:
            if job_id in POC7_JOBS:
                POC7_JOBS[job_id].update({
                    "status": "failed",
                    "error": str(exc),
                })


@app.route("/api/poc7/detect", methods=["POST"])
def detect_email_flooding_poc7():
    user_id = authenticated_mail_user()
    if not user_id:
        return error_response("Please sign in to SmartMail.", 401)

    job_id = str(uuid.uuid4())

    with POC7_JOBS_LOCK:
        POC7_JOBS[job_id] = {
            "user_id": str(user_id),
            "status": "processing",
            "result": None,
        }

    worker = threading.Thread(
        target=_poc7_background_worker,
        args=(user_id, job_id),
        daemon=True,
    )
    worker.start()

    return jsonify({
        "success": True,
        "processing": True,
        "job_id": job_id,
    }), 202


@app.route("/api/poc7/status/<job_id>", methods=["GET"])
def poc7_job_status(job_id):
    user_id = authenticated_mail_user()
    if not user_id:
        return error_response("Please sign in to SmartMail.", 401)

    with POC7_JOBS_LOCK:
        job = POC7_JOBS.get(job_id)

        if not job or job["user_id"] != str(user_id):
            return error_response("POC7 job not found.", 404)

        response = dict(job)

    if response["status"] == "completed":
        return jsonify(response["result"])

    if response["status"] == "failed":
        return error_response(response.get("error", "POC7 scan failed."), 500)

    return jsonify({
        "success": True,
        "processing": True,
        "job_id": job_id,
    }), 202
# ---------------------------------------------------------
# RUN SERVER WITH LOCAL HTTPS
# ---------------------------------------------------------

if __name__ == "__main__":
    ssl_cert = os.path.join(BASE_DIR, "localhost+1.pem")
    ssl_key = os.path.join(BASE_DIR, "localhost+1-key.pem")

    if not os.path.isfile(ssl_cert):
        raise FileNotFoundError(
            f"HTTPS certificate not found: {ssl_cert}"
        )

    if not os.path.isfile(ssl_key):
        raise FileNotFoundError(
            f"HTTPS private key not found: {ssl_key}"
        )

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True,
        ssl_context=(ssl_cert, ssl_key),
    )


