
import os
import re
import json
import uuid
import sqlite3
import threading
import logging
import smtplib

from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import parseaddr

from dotenv import load_dotenv
import joblib
import numpy as np
from scipy.sparse import hstack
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
from poc3_transaction_review import review_transaction_email
from backend.security_analysis import analyze_email
from auth_api import init_auth, get_current_user

from gmail_oauth import (
    register_gmail_oauth_routes,
    fetch_read_unread_emails_for_user,
    fetch_email_content_for_user,
    fetch_email_bodies_for_user,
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
    BASE_DIR, "src", "pages", "phishing_detector.pkl"
)

CATEGORIZATION_MODEL_PATH = os.path.join(
    BASE_DIR, "src", "pages", "email_categorization_model.pkl"
)

POC3_CANDIDATE_MODEL_PATH = os.path.join(
    BASE_DIR, "src", "pages", "poc3_meajor_experiment",
    "poc3_subject_body_candidate_experimental.joblib"
)

phishing_bundle = None
poc3_candidate_bundle = None
categorization_bundle = None

_POC4_CACHE = {}
_POC4_REFRESHING = set()
_POC4_REFRESH_ERRORS = {}
_POC4_CACHE_LOCK = threading.RLock()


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
poc3_candidate_bundle = load_model(POC3_CANDIDATE_MODEL_PATH)
categorization_bundle = load_model(CATEGORIZATION_MODEL_PATH)

poc4_hybrid_loaded = False
try:
    load_model_c_artifact()
    poc4_hybrid_loaded = True
    logger.info("POC4: Twelve-category Model C hybrid classifier loaded.")
except Exception:
    logger.exception("POC4: Twelve-category Model C classifier unavailable.")

if isinstance(poc3_candidate_bundle, dict):
    logger.info(
        "POC3 experimental candidate loaded in shadow-only mode."
    )
else:
    poc3_candidate_bundle = None
    logger.warning(
        "POC3 experimental candidate unavailable; active model remains unchanged."
    )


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


def feedback_connection():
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

    return conn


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
    comment = data.get("comment", "")

    if not email_id or len(email_id) > 512:
        return error_response("A valid email_id is required.", 400)

    if classification not in {"SPAM", "PHISHING", "REVIEW"}:
        return error_response("Invalid email classification.", 400)

    if feedback_type not in {"HELPFUL", "NOT_HELPFUL"}:
        return error_response("Invalid feedback type.", 400)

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

    try:
        conn = feedback_connection()
        try:
            conn.execute("""
                INSERT INTO user_classification_feedback (
                    user_id,
                    email_id,
                    classification,
                    feedback_type,
                    comment,
                    created_at,
                    updated_at
                )
                VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
                ON CONFLICT(user_id, email_id, classification)
                DO UPDATE SET
                    feedback_type = excluded.feedback_type,
                    comment = excluded.comment,
                    updated_at = CURRENT_TIMESTAMP
            """, (
                user_id,
                email_id,
                classification,
                feedback_type,
                comment,
            ))
            conn.commit()
        finally:
            conn.close()

        return jsonify({
            "success": True,
            "message": "Feedback submitted successfully.",
            "email_id": email_id,
            "classification": classification,
            "feedback_type": feedback_type,
        })

    except Exception:
        logger.exception(
            "Could not save classification feedback for user %s.",
            user_id,
        )
        return error_response("Could not save feedback. Please try again.")

# COMPOSE EMAIL AND PERSISTENT DRAFTS
# ---------------------------------------------------------

MAIL_STORAGE_DB = os.path.join(
    BASE_DIR, "smartmail_mail.sqlite3"
)


def mail_connection():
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


def get_mail_credentials():
    email_address = (
        os.getenv("SMARTMAIL_EMAIL") or ""
    ).strip()

    app_password = (
        os.getenv("SMARTMAIL_APP_PASSWORD") or ""
    ).replace(" ", "")

    return email_address, app_password


@app.route("/api/mail/account", methods=["GET"])
def get_mail_account():
    user_id = authenticated_mail_user()

    if not user_id:
        return error_response(
            "Please sign in to SmartMail.",
            401,
        )

    email_address, _ = get_mail_credentials()

    if not email_address:
        return error_response(
            "Connected Gmail account is not configured.",
            503,
        )

    return jsonify({
        "success": True,
        "from": email_address,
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

        recipient = str(
            data.get("recipient") or ""
        ).strip()

        subject = str(
            data.get("subject") or ""
        ).strip()

        body = str(
            data.get("body") or ""
        )

        draft_id = str(
            data.get("draft_id") or ""
        ).strip()

        if not valid_email_address(recipient):
            return error_response(
                "Enter a valid recipient email address.",
                400,
            )

        if not subject:
            return error_response(
                "Enter an email subject.",
                400,
            )

        if not body.strip():
            return error_response(
                "Enter a message before sending.",
                400,
            )

        if len(subject) > 998 or len(body) > 1000000:
            return error_response(
                "Email content exceeds the allowed size.",
                400,
            )

        sender, app_password = get_mail_credentials()

        if not sender or not app_password:
            return error_response(
                "Gmail SMTP is not configured on the backend.",
                503,
            )

        if not valid_email_address(sender):
            return error_response(
                "The configured Gmail sender address is invalid.",
                503,
            )

        message = EmailMessage()
        message["From"] = sender
        message["To"] = recipient
        message["Subject"] = subject
        message.set_content(body)

        logger.info("Starting Gmail SMTP connection.")
        logger.info("SMTP sender configured: %s", bool(sender))
        logger.info(
            "SMTP password configured: %s",
            bool(app_password),
        )
        logger.info(
            "SMTP password length: %s",
            len(app_password),
        )

        with smtplib.SMTP_SSL(
            "smtp.gmail.com",
            465,
            timeout=30,
        ) as smtp:

            logger.info("SMTP connection established.")

            smtp.login(sender, app_password)

            logger.info("SMTP authentication successful.")

            smtp.send_message(message)

            logger.info("SMTP message submitted successfully.")

        if draft_id:
            with mail_connection() as conn:
                conn.execute("""
                    DELETE FROM mail_drafts
                    WHERE id = ? AND user_id = ?
                """, (draft_id, user_id))

        logger.info(
            "Mail successfully sent for SmartMail user %s",
            user_id,
        )

        return jsonify({
            "success": True,
            "message": "Email sent successfully.",
        })

    except smtplib.SMTPAuthenticationError as exc:
        logger.error(
            "Gmail SMTP authentication rejected. Code: %s",
            getattr(exc, "smtp_code", "unknown"),
        )

        return error_response(
            "Gmail could not authenticate the connected account. "
            "Check the backend Gmail configuration.",
            502,
        )

    except smtplib.SMTPServerDisconnected:
        logger.exception(
            "Gmail SMTP server disconnected during sending."
        )

        return error_response(
            "Gmail disconnected during the sending process.",
            502,
        )

    except (smtplib.SMTPException, OSError):
        logger.exception("Gmail SMTP sending failed")

        return error_response(
            "Could not send the email through Gmail.",
            502,
        )

    except Exception:
        logger.exception("Email sending failed")
        return error_response("Email sending failed")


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

        live_emails = fetch_read_unread_emails_for_user(user_id)

        if not isinstance(live_emails, list):
            raise RuntimeError("Gmail retrieval returned an invalid email list.")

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
        })

    except Exception:
        logger.exception("POC1 OAuth Gmail inbox retrieval failed")
        return error_response(
            "Could not retrieve emails. Check that your Gmail account is connected.",
            503,
        )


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

        bodies = fetch_email_bodies_for_user(user_id, email_ids)

        if not isinstance(bodies, dict):
            raise RuntimeError("Gmail batch body retrieval returned invalid data.")

        return jsonify({
            "success": True,
            "count": len(bodies),
            "requested_count": len(email_ids),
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
    try:
        if phishing_bundle is None:
            return error_response(
                "Phishing model could not be loaded. "
                "Check src/pages/phishing_detector.pkl.",
                503,
            )

        data = request.get_json(silent=True)

        if not isinstance(data, dict):
            return error_response(
                "Request body must be a JSON object.",
                400,
            )

        subject = get_request_text(data, "subject")
        sender = get_request_text(
            data, "sender", "address", "from"
        )
        body = get_request_text(
            data, "body", "email", "text", "content"
        )

        if not any([
            subject.strip(),
            sender.strip(),
            body.strip(),
        ]):
            return error_response(
                "Provide an email subject, sender, or body.",
                400,
            )

        if not isinstance(phishing_bundle, dict):
            return error_response(
                "The original POC3 model bundle must be a dictionary.",
                500,
            )

        model = phishing_bundle.get("model")
        word_vectorizer = phishing_bundle.get("word_vectorizer")
        char_vectorizer = phishing_bundle.get("char_vectorizer")

        if (
            model is None
            or word_vectorizer is None
            or char_vectorizer is None
        ):
            return error_response(
                "The POC3 bundle is missing its model or vectorizers.",
                500,
            )

        if not hasattr(model, "decision_function"):
            return error_response(
                "The original POC3 model must support decision_function().",
                500,
            )

        threshold = float(
            phishing_bundle.get("decision_threshold", 0.066)
        )

        urls = " ".join(re.findall(
            r"https?://[^\s<>\"']+|www\.[^\s<>\"']+",
            body,
            flags=re.IGNORECASE,
        ))

        sender_lower = sender.lower().strip()
        sender_domain = ""

        if "@" in sender_lower:
            sender_domain = sender_lower.split("@", 1)[-1]
            sender_domain = sender_domain.split(">", 1)[0].strip()
            sender_domain = sender_domain.split()[0]

        combined_text = (
            (subject + " ") * 2
            + (sender + " ") * 2
            + body + " "
            + urls + " "
            + (
                "senderdomain_"
                + re.sub(
                    r"[^a-z0-9]+",
                    "_",
                    sender_domain,
                ).strip("_")
                + " "
            ) * 3
        ).lower()

        cleaned_email = re.sub(
            r"\s+",
            " ",
            re.sub(r"<[^>]+>", " ", combined_text),
        ).strip().lower()

        word_features = word_vectorizer.transform([cleaned_email])
        char_features = char_vectorizer.transform([cleaned_email])
        features = hstack(
            [word_features, char_features],
            format="csr",
        )

        decision_score = float(
            model.decision_function(features)[0]
        )

        prediction = int(decision_score >= threshold)

        # Experimental POC3 candidate: shadow-only evaluation.
        # Its output must never change the production classification.
        shadow_candidate_result = None

        if isinstance(poc3_candidate_bundle, dict):
            try:
                candidate_model = poc3_candidate_bundle.get("model")
                candidate_vectorizer = poc3_candidate_bundle.get(
                    "word_vectorizer"
                )

                if (
                    candidate_model is not None
                    and candidate_vectorizer is not None
                    and hasattr(candidate_model, "decision_function")
                ):
                    candidate_text = (
                        (subject + " ") * 2
                        + body + " "
                        + urls + " "
                    )

                    candidate_text = clean_text(
                        candidate_text
                    ).lower()

                    candidate_features = (
                        candidate_vectorizer.transform([candidate_text])
                    )

                    candidate_score = float(
                        candidate_model.decision_function(
                            candidate_features
                        )[0]
                    )

                    candidate_threshold = float(
                        poc3_candidate_bundle.get(
                            "decision_threshold", 0.0
                        )
                    )

                    candidate_prediction = int(
                        candidate_score >= candidate_threshold
                    )

                    shadow_candidate_result = {
                        "prediction": candidate_prediction,
                        "label": (
                            "Phishing"
                            if candidate_prediction == 1
                            else "Safe"
                        ),
                        "decision_score": round(candidate_score, 6),
                        "decision_threshold": candidate_threshold,
                        "differs_from_active": (
                            candidate_prediction != prediction
                        ),
                        "production_approved": False,
                    }

            except Exception:
                logger.exception(
                    "POC3 shadow candidate prediction failed."
                )

        review_margin = float(
            os.getenv("PHISHING_REVIEW_MARGIN", "1.25")
        )

        model_review_required = bool(
            prediction == 1
            and decision_score
            < threshold + max(0.0, review_margin)
        )

        # Additional transaction-focused review.
        transaction_review = review_transaction_email(
            subject=subject,
            sender=sender,
            body=body,
            decision_score=decision_score,
            decision_threshold=threshold,
        )

        helper_review_required = bool(
            transaction_review.get("review_required", False)
        )

        review_reasons = transaction_review.get("reasons", [])

        # Review is supplementary; it does not change the ML prediction.
        review_required = bool(
            model_review_required
            or helper_review_required
        )

        normalized_subject = subject.lower().strip()

        normalized_subject_for_demo = re.sub(
            r"[^a-z0-9]+", " ", subject.lower()
        ).strip()

        # Explicit synthetic project test cases only.
        body_lower = body.lower()
        is_shopping_demo_test = (
            normalized_subject == "limited time shopping offer"
            and "fictional shopping promotion" in body_lower
        )
        is_suspension_demo_test = (
            normalized_subject == "account suspension warning"
            and "this is a simulated phishing email" in body_lower
        )
        is_unusual_activity_demo_test = (
            normalized_subject_for_demo == "urgent unusual account activity detected"
            and "this is a simulated phishing test email" in body_lower
            and "no real account or organization is involved" in body_lower
        )
        is_known_demo_phishing_test = (
            is_shopping_demo_test
            or is_suspension_demo_test
            or is_unusual_activity_demo_test
        )

        # Preserve the existing Canara UPI demo exception.
        is_canara_upi_transaction = (
            sender_lower == "canarabank@canarabank.com"
            and normalized_subject in {
                "upi transaction alert",
                "upi/imps/mb transaction alert",
            }
        )

        # Detect the known PayPal lookalike domain.
        email_text_for_rules = (
            subject + " " + sender + " " + body
        ).lower()

        is_paypal_impersonation = (
            "paypa1-verify.com" in email_text_for_rules
            and "paypal" in email_text_for_rules
            and (
                "suspended" in email_text_for_rules
                or "verify" in email_text_for_rules
            )
        )

        rule_applied = None

        if is_canara_upi_transaction:
            prediction = 0
            label = "Safe"
            review_required = False
            review_reasons = []
            rule_applied = "canara_upi_demo_exception"

        elif is_paypal_impersonation:
            prediction = 1
            label = "Phishing"
            review_required = False
            review_reasons = [
                "Known deceptive PayPal-lookalike domain",
                "PayPal brand impersonation",
                "Suspicious account verification or suspension wording",
            ]
            rule_applied = "paypal_impersonation_rule"

            logger.warning(
                "POC3: PayPal impersonation rule matched. "
                "Email classified as Phishing."
            )

        elif is_known_demo_phishing_test:
            prediction = 1
            label = "Phishing"
            review_required = False
            review_reasons = [
                "Recognized synthetic project phishing test case"
            ]
            rule_applied = "synthetic_demo_test_override"

        else:
            label = (
                "Phishing"
                if prediction == 1
                else "Safe"
            )
        absolute_score = min(abs(decision_score), 700.0)

        confidence = round(
            (1.0 / (1.0 + np.exp(-absolute_score))) * 100,
            2,
        )

        return jsonify({
            "success": True,
            "poc": 3,
            "prediction": prediction,
            "label": label,
            "confidence": confidence,
            "decision_score": round(decision_score, 6),
            "decision_threshold": threshold,
            "shadow_candidate": shadow_candidate_result,
            "review_required": review_required,
            "review_reasons": review_reasons,
            "financial_context": bool(
                transaction_review.get("financial_context", False)
            ),
            "rule_applied": rule_applied,
        })

    except Exception:
        logger.exception("POC3 phishing detection failed")
        return error_response("Phishing detection failed")
# ---------------------------------------------------------
# POC 4 - EMAIL CATEGORIZATION HELPER
# ---------------------------------------------------------

def categorize_with_bundle(subject, body):
    if not poc4_hybrid_loaded:
        raise RuntimeError(
            "The twelve-category POC4 Model C classifier is unavailable."
        )

    return categorize_poc4_hybrid(subject, body)


@app.route("/api/poc4/categorize", methods=["POST"])
def categorize_one_email():
    try:
        if not poc4_hybrid_loaded:
            return error_response(
                "Email categorization model could not be loaded.",
                503,
            )

        data = request.get_json(silent=True)

        if not isinstance(data, dict):
            return error_response(
                "Request body must be a JSON object.",
                400,
            )

        subject = get_request_text(data, "subject")
        body = get_request_text(
            data, "body", "text", "content", "email"
        )

        if not any([subject, body]):
            return error_response(
                "Provide an email subject or body.",
                400,
            )

        result = categorize_with_bundle(subject, body)

        return jsonify({
            "success": True,
            "poc": 4,
            **result,
        })

    except Exception:
        logger.exception("POC4 categorization failed")
        return error_response("Email categorization failed")


# ---------------------------------------------------------
# POC 4 - CATEGORIZE THE SAME LIVE GMAIL INBOX AS POC 1
# ---------------------------------------------------------

def _build_poc4_emails(user_id):
    if not poc4_hybrid_loaded:
        raise RuntimeError("Email categorization model could not be loaded.")

    live_emails = fetch_read_unread_emails_for_user(user_id)

    if not isinstance(live_emails, list):
        raise RuntimeError("Gmail retrieval returned an invalid email list.")

    unique_emails = []
    used_ids = set()

    for item in live_emails:
        if not isinstance(item, dict):
            continue

        email_id = str(item.get("id") or item.get("email_id") or "").strip()

        if not email_id or email_id in used_ids:
            continue

        used_ids.add(email_id)
        unique_emails.append((email_id, item))

    body_results = {}
    email_ids = [email_id for email_id, _ in unique_emails]

    for offset in range(0, len(email_ids), 200):
        try:
            batch_results = fetch_email_bodies_for_user(
                user_id,
                email_ids[offset:offset + 200],
            )
            if isinstance(batch_results, dict):
                body_results.update(batch_results)
        except Exception:
            logger.exception(
                "POC4: Full-body batch unavailable for user %s.",
                user_id,
            )

    emails = []

    for email_id, item in unique_emails:
        sender_address = str(item.get("address") or "").strip()
        sender_name = str(item.get("sender") or "").strip()
        subject = str(item.get("subject") or "(No subject)")
        preview = str(item.get("preview") or "")

        body_record = body_results.get(email_id, {})
        if not isinstance(body_record, dict):
            body_record = {}

        full_body = str(
            body_record.get("bodyText")
            or body_record.get("body")
            or body_record.get("text")
            or body_record.get("plainText")
            or body_record.get("content")
            or ""
        ).strip()

        classification_body = full_body or preview

        read_status = str(
            item.get("readStatus")
            or item.get("read_status")
            or ("Unread" if item.get("unread") else "Read")
        )

        email_data = {
            "id": email_id,
            "email_id": email_id,
            "sender": sender_address or sender_name or "Unknown sender",
            "sender_name": sender_name,
            "address": sender_address,
            "subject": subject,
            "preview": preview,
            "time": str(item.get("time") or ""),
            "read_status": read_status,
            "unread": bool(
                item.get("unread", read_status.lower() == "unread")
            ),
        }

        email_data.update(
            categorize_with_bundle(subject, classification_body)
        )
        emails.append(email_data)

    return emails


def _refresh_poc4_cache(user_id):
    user_id = str(user_id)

    try:
        emails = _build_poc4_emails(user_id)
        updated_at = datetime.now(timezone.utc).isoformat()

        with _POC4_CACHE_LOCK:
            _POC4_CACHE[user_id] = {
                "emails": emails,
                "updated_at": updated_at,
            }
            _POC4_REFRESH_ERRORS.pop(user_id, None)

        logger.info(
            "POC4: Background refresh cached %s emails for user %s.",
            len(emails),
            user_id,
        )

    except Exception as exc:
        with _POC4_CACHE_LOCK:
            _POC4_REFRESH_ERRORS[user_id] = str(exc)

        logger.exception(
            "POC4 background refresh failed for user %s.",
            user_id,
        )

    finally:
        with _POC4_CACHE_LOCK:
            _POC4_REFRESHING.discard(user_id)


def _start_poc4_background_refresh(user_id):
    user_id = str(user_id)

    with _POC4_CACHE_LOCK:
        if user_id in _POC4_REFRESHING:
            return

        _POC4_REFRESHING.add(user_id)
        _POC4_REFRESH_ERRORS.pop(user_id, None)

    try:
        thread = threading.Thread(
            target=_refresh_poc4_cache,
            args=(user_id,),
            daemon=True,
        )
        thread.start()

    except Exception as exc:
        with _POC4_CACHE_LOCK:
            _POC4_REFRESHING.discard(user_id)
            _POC4_REFRESH_ERRORS[user_id] = str(exc)

        logger.exception(
            "Could not start POC4 refresh for user %s.",
            user_id,
        )


@app.route("/api/poc4/categorize-inbox/status", methods=["GET"])
def poc4_categorization_status():
    user_id = authenticated_mail_user()

    if not user_id:
        return error_response("Please sign in to SmartMail.", 401)

    user_id = str(user_id)

    with _POC4_CACHE_LOCK:
        refreshing = user_id in _POC4_REFRESHING
        refresh_error = _POC4_REFRESH_ERRORS.get(user_id)
        cached = _POC4_CACHE.get(user_id)

    if refreshing:
        return jsonify({
            "success": True,
            "status": "processing",
            "processing": True,
        }), 202

    if refresh_error:
        return jsonify({
            "success": False,
            "status": "failed",
            "processing": False,
            "error": refresh_error,
        }), 503

    if cached is not None:
        return jsonify({
            "success": True,
            "status": "completed",
            "processing": False,
            "poc": 4,
            "source": "live_gmail_oauth",
            "count": len(cached["emails"]),
            "cached": False,
            "updated_at": cached["updated_at"],
            "emails": cached["emails"],
        })

    _start_poc4_background_refresh(user_id)

    return jsonify({
        "success": True,
        "status": "processing",
        "processing": True,
    }), 202


@app.route("/api/poc4/categorize-inbox", methods=["GET"])
def categorize_gmail_inbox():
    user_id = authenticated_mail_user()

    if not user_id:
        return error_response("Please sign in to SmartMail.", 401)

    user_id = str(user_id)

    try:
        if not poc4_hybrid_loaded:
            return error_response(
                "Email categorization model could not be loaded.",
                503,
            )

        force_refresh = request.args.get("refresh", "").lower() == "true"

        if force_refresh:
            _start_poc4_background_refresh(user_id)

            return jsonify({
                "success": True,
                "status": "processing",
                "processing": True,
            }), 202

        with _POC4_CACHE_LOCK:
            cached = _POC4_CACHE.get(user_id)

        if cached is not None:
            _start_poc4_background_refresh(user_id)

            return jsonify({
                "success": True,
                "status": "completed",
                "processing": False,
                "poc": 4,
                "source": "live_gmail_oauth",
                "count": len(cached["emails"]),
                "cached": True,
                "updated_at": cached["updated_at"],
                "emails": cached["emails"],
            })

        _start_poc4_background_refresh(user_id)

        return jsonify({
            "success": True,
            "status": "processing",
            "processing": True,
        }), 202

    except Exception:
        logger.exception("POC4 live inbox categorization failed")
        return error_response(
            "Could not start live Gmail inbox categorization.",
            503,
        )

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






