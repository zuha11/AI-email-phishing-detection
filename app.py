
import os
import re
import json
import uuid
import sqlite3
import logging
import smtplib
import hashlib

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
from poc3_transaction_review import review_transaction_email
from backend.security_analysis import analyze_email as analyze_poc3_email
from auth_api import init_auth, get_current_user

from gmail_oauth import (
    register_gmail_oauth_routes,
    fetch_read_unread_emails_for_user,
    fetch_email_content_for_user,
    fetch_email_bodies_for_user,
    get_gmail_status,
)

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

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("SmartMail")


ALLOWED_FRONTEND_ORIGINS = [
    "https://localhost:5173",
    "https://127.0.0.1:5173",
    "https://localhost:5174",
    "https://127.0.0.1:5174",
    "https://localhost:5175",
    "https://127.0.0.1:5175",
]

CORS(
    app,
    supports_credentials=True,
    origins=ALLOWED_FRONTEND_ORIGINS,
    allow_headers=["Content-Type", "Authorization"],
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
)

@app.after_request
def add_cors_headers(response):
    origin = request.headers.get("Origin")
    if origin in ALLOWED_FRONTEND_ORIGINS:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
        response.headers["Vary"] = "Origin"
    return response

# Initialize authentication routes.
init_auth(app)


# ---------------------------------------------------------
# MODEL PATHS
# ---------------------------------------------------------

PHISHING_MODEL_PATH = os.path.join(
    BASE_DIR, "src", "pages", "phishing_detector.pkl"
)

CATEGORIZATION_MODEL_PATH = os.path.join(
    BASE_DIR, "src", "pages", "email_categorization_model.pkl"
)

phishing_bundle = None
categorization_bundle = None


# ---------------------------------------------------------
# POC4 SQLITE CACHE CONFIGURATION
# ---------------------------------------------------------

POC4_CACHE_DB = os.path.join(
    BASE_DIR, "poc4_category_cache.sqlite3"
)

POC4_CACHE_VERSION = "1"


def poc4_cache_connection():
    conn = sqlite3.connect(POC4_CACHE_DB, timeout=30)
    conn.row_factory = sqlite3.Row

    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=30000")

    conn.execute("""
        CREATE TABLE IF NOT EXISTS poc4_category_cache (
            user_id TEXT NOT NULL,
            email_id TEXT NOT NULL,
            content_hash TEXT NOT NULL,
            prediction_json TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            PRIMARY KEY (user_id, email_id)
        )
    """)

    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_poc4_cache_user
        ON poc4_category_cache(user_id)
    """)

    return conn


def poc4_content_hash(subject, body):
    normalized_subject = clean_text(subject).lower()
    normalized_body = clean_text(body).lower()

    content = (
        POC4_CACHE_VERSION
        + "\n"
        + normalized_subject
        + "\n"
        + normalized_body
    )

    return hashlib.sha256(
        content.encode("utf-8")
    ).hexdigest()


# ---------------------------------------------------------
# POC2 MODEL STATUS
# ---------------------------------------------------------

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
            return value

    return ""


# ---------------------------------------------------------
# PERSISTENT THREAT HISTORY
# ---------------------------------------------------------

THREAT_HISTORY_DB = os.path.join(
    BASE_DIR, "auth_users.sqlite3"
)


def history_connection():
    conn = sqlite3.connect(THREAT_HISTORY_DB)
    conn.row_factory = sqlite3.Row

    conn.execute("""
        CREATE TABLE IF NOT EXISTS threat_scan_history (
            email_id TEXT PRIMARY KEY,
            threat_json TEXT,
            scanned INTEGER NOT NULL DEFAULT 1,
            scanned_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
    """)

    return conn


@app.route("/api/threat-history", methods=["GET"])
def get_threat_history():
    try:
        with history_connection() as conn:
            rows = conn.execute("""
                SELECT email_id, threat_json
                FROM threat_scan_history
                ORDER BY scanned_at DESC
            """).fetchall()

        threats = []
        scanned_ids = []

        for row in rows:
            scanned_ids.append(str(row["email_id"]))

            if row["threat_json"]:
                try:
                    threats.append(json.loads(row["threat_json"]))
                except (TypeError, json.JSONDecodeError):
                    logger.warning(
                        "Invalid saved threat JSON for %s",
                        row["email_id"],
                    )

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
    try:
        data = request.get_json(silent=True)

        if not isinstance(data, dict):
            return error_response(
                "Request body must be a JSON object.",
                400,
            )

        email_id = str(data.get("email_id") or "").strip()

        if not email_id:
            return error_response("email_id is required.", 400)

        threat = data.get("threat")

        if threat is not None and not isinstance(threat, dict):
            return error_response(
                "threat must be an object or null.",
                400,
            )

        required = {
            "id", "sender", "subject", "type", "email",
            "category", "reason", "body", "time",
            "spamPrediction", "phishingPrediction",
        }

        if threat is not None and not required.issubset(threat):
            return error_response(
                "Threat record is missing required fields.",
                400,
            )

        if (
            threat is not None
            and str(threat.get("type", "")).upper()
            not in {"SPAM", "PHISHING"}
        ):
            return error_response(
                "Threat type must be SPAM or PHISHING.",
                400,
            )

        encoded = (
            json.dumps(threat, ensure_ascii=False)
            if threat is not None else None
        )

        with history_connection() as conn:
            conn.execute("""
                INSERT INTO threat_scan_history (
                    email_id, threat_json, scanned, scanned_at
                )
                VALUES (?, ?, 1, ?)
                ON CONFLICT(email_id) DO UPDATE SET
                    threat_json = excluded.threat_json,
                    scanned = 1,
                    scanned_at = excluded.scanned_at
            """, (
                email_id,
                encoded,
                datetime.now(timezone.utc).isoformat(),
            ))

        return jsonify({
            "success": True,
            "email_id": email_id,
        })

    except Exception:
        logger.exception("Threat history save failed")
        return error_response("Could not save threat scan history")


# ---------------------------------------------------------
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


# ---------------------------------------------------------
# USER-SPECIFIC EMAIL FEEDBACK
# ---------------------------------------------------------

EMAIL_FEEDBACK_DB = os.path.join(
    BASE_DIR, "email_feedback.sqlite3"
)


def feedback_connection():
    conn = sqlite3.connect(
        EMAIL_FEEDBACK_DB,
        timeout=30,
    )

    conn.row_factory = sqlite3.Row

    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=30000")

    conn.execute("""
        CREATE TABLE IF NOT EXISTS email_feedback (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            email_id TEXT NOT NULL,
            classification TEXT NOT NULL,
            feedback_type TEXT NOT NULL,
            comment TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        )
    """)

    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_email_feedback_user
        ON email_feedback(user_id, created_at)
    """)

    return conn


@app.route("/api/feedback", methods=["POST"])
def submit_email_feedback():
    user_id = authenticated_mail_user()

    if not user_id:
        return error_response(
            "Please sign in to submit feedback.",
            401,
        )

    try:
        data = request.get_json(silent=True)

        if not isinstance(data, dict):
            return error_response(
                "Request body must be a JSON object.",
                400,
            )

        email_id = str(data.get("email_id") or "").strip()
        classification = str(
            data.get("classification") or ""
        ).strip().upper()

        feedback_type = str(
            data.get("feedback_type") or ""
        ).strip().upper()

        comment = str(data.get("comment") or "").strip()

        if not email_id:
            return error_response("Email ID is required.", 400)

        if len(email_id) > 256:
            return error_response("Invalid email ID.", 400)

        if classification not in {"PHISHING", "SPAM", "REVIEW"}:
            return error_response(
                "Invalid email classification.",
                400,
            )

        if feedback_type not in {"HELPFUL", "NOT_HELPFUL"}:
            return error_response(
                "Choose Helpful or Not helpful.",
                400,
            )

        if len(comment) > 2000:
            return error_response(
                "Feedback comment cannot exceed 2000 characters.",
                400,
            )

        try:
            email_data = fetch_email_content_for_user(
                user_id,
                email_id,
            )
        except Exception:
            logger.exception(
                "Could not verify feedback email for user %s",
                user_id,
            )
            return error_response(
                "Could not verify this email. Please try again.",
                503,
            )

        if not email_data:
            return error_response(
                "This email could not be found in your account.",
                404,
            )

        feedback_id = str(uuid.uuid4())
        created_at = datetime.now(timezone.utc).isoformat()

        with feedback_connection() as conn:
            conn.execute("""
                INSERT INTO email_feedback (
                    id, user_id, email_id, classification,
                    feedback_type, comment, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                feedback_id,
                user_id,
                email_id,
                classification,
                feedback_type,
                comment,
                created_at,
            ))

        logger.info(
            "Email feedback saved for authenticated user %s",
            user_id,
        )

        return jsonify({
            "success": True,
            "message": "Feedback submitted successfully.",
            "feedback_id": feedback_id,
        }), 201

    except Exception:
        logger.exception("Could not save email feedback.")
        return error_response(
            "Could not submit feedback. Please try again.",
            500,
        )


# ---------------------------------------------------------
# EMAIL VALIDATION AND SMTP HELPERS
# ---------------------------------------------------------

def valid_email_address(address):
    address = str(address or "").strip()

    if not address or len(address) > 254:
        return False

    parsed_name, parsed_address = parseaddr(address)

    if parsed_address != address:
        return False

    return bool(re.fullmatch(
        r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
        r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}"
        r"[A-Za-z0-9])?"
        r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}"
        r"[A-Za-z0-9])?)+",
        address,
    ))


def get_mail_credentials():
    email_address = (
        os.getenv("SMARTMAIL_EMAIL") or ""
    ).strip()

    app_password = (
        os.getenv("SMARTMAIL_APP_PASSWORD") or ""
    ).replace(" ", "")

    return email_address, app_password


# ---------------------------------------------------------
# MAIL ACCOUNT
# ---------------------------------------------------------

@app.route("/api/mail/account", methods=["GET"])
def get_mail_account():
    user_id = authenticated_mail_user()

    if not user_id:
        return error_response(
            "Please sign in to SmartMail.",
            401,
        )

    try:
        gmail_status = get_gmail_status(user_id)

        if not isinstance(gmail_status, dict):
            raise RuntimeError(
                "Gmail status returned an invalid response."
            )

        if not gmail_status.get("connected"):
            return jsonify({
                "success": True,
                "connected": False,
                "from": None,
                "message": "No Gmail account is connected.",
            })

        email_address = gmail_status.get("gmail_address")

        if not email_address:
            return jsonify({
                "success": True,
                "connected": False,
                "from": None,
                "message": "Connected Gmail address is unavailable.",
            })

        return jsonify({
            "success": True,
            "connected": True,
            "from": email_address,
            "gmail_address": email_address,
        })

    except Exception:
        logger.exception(
            "Could not retrieve Gmail account for user %s",
            user_id,
        )
        return error_response(
            "Could not retrieve the connected Gmail account.",
            503,
        )


# ---------------------------------------------------------
# MAIL DRAFTS
# ---------------------------------------------------------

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
            return error_response("Recipient address is too long.", 400)

        if len(subject) > 998:
            return error_response("Subject is too long.", 400)

        if len(body) > 1000000:
            return error_response("Message is too large.", 400)

        if not draft_id:
            draft_id = str(uuid.uuid4())

        updated_at = datetime.now(timezone.utc).isoformat()

        with mail_connection() as conn:
            existing = conn.execute("""
                SELECT id
                FROM mail_drafts
                WHERE id = ? AND user_id = ?
            """, (draft_id, user_id)).fetchone()

            if existing:
                conn.execute("""
                    UPDATE mail_drafts
                    SET recipient = ?, subject = ?, body = ?,
                        updated_at = ?
                    WHERE id = ? AND user_id = ?
                """, (
                    recipient, subject, body,
                    updated_at, draft_id, user_id,
                ))
            else:
                draft_id = str(uuid.uuid4())

                conn.execute("""
                    INSERT INTO mail_drafts (
                        id, user_id, recipient,
                        subject, body, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                """, (
                    draft_id, user_id, recipient,
                    subject, body, updated_at,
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
            return error_response("Draft not found.", 404)

        return jsonify({
            "success": True,
            "message": "Draft deleted successfully.",
        })

    except Exception:
        logger.exception("Could not delete mail draft")
        return error_response("Could not delete draft")


# ---------------------------------------------------------
# SEND EMAIL
# ---------------------------------------------------------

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

        recipient = str(data.get("recipient") or "").strip()
        subject = str(data.get("subject") or "").strip()
        body = str(data.get("body") or "")
        draft_id = str(data.get("draft_id") or "").strip()

        if not valid_email_address(recipient):
            return error_response(
                "Enter a valid recipient email address.",
                400,
            )

        if not subject:
            return error_response("Enter an email subject.", 400)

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
        logger.info("SMTP password configured: %s", bool(app_password))
        logger.info("SMTP password length: %s", len(app_password))

        with smtplib.SMTP_SSL(
            "smtp.gmail.com", 465, timeout=30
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
        "poc4_model_loaded": categorization_bundle is not None,
        "poc6_available": callable(analyze_email_flooding),
    })


# ---------------------------------------------------------
# POC 1 - LIVE GMAIL EMAIL READ AND UNREAD
# ---------------------------------------------------------

@app.route("/api/poc1/emails", methods=["GET"])
def get_poc1_emails():
    user_id = authenticated_mail_user()

    if not user_id:
        return error_response("Please sign in to SmartMail.", 401)

    try:
        logger.info(
            "POC1: Fetching inbox for authenticated Gmail user."
        )

        live_emails = fetch_read_unread_emails_for_user(user_id)

        if not isinstance(live_emails, list):
            raise RuntimeError(
                "Gmail retrieval returned an invalid email list."
            )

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
                "sender": (
                    sender_address or sender_name or "Unknown sender"
                ),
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
                    item.get(
                        "unread",
                        read_status.lower() == "unread",
                    )
                ),
            })

        logger.info(
            "POC1: Retrieved %s Gmail emails.",
            len(emails),
        )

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
            return error_response(
                "Email IDs must be provided as a list.",
                400,
            )

        email_ids = list(dict.fromkeys(
            str(value).strip()
            for value in requested_ids
            if value is not None and str(value).strip()
        ))

        if not email_ids:
            return error_response(
                "No valid email IDs supplied.",
                400,
            )

        if len(email_ids) > 200:
            return error_response(
                "Too many email IDs supplied. Maximum is 200.",
                400,
            )

        bodies = fetch_email_bodies_for_user(user_id, email_ids)

        if not isinstance(bodies, dict):
            raise RuntimeError(
                "Gmail batch body retrieval returned invalid data."
            )

        return jsonify({
            "success": True,
            "count": len(bodies),
            "requested_count": len(email_ids),
            "bodies": bodies,
        })

    except Exception:
        logger.exception(
            "POC1 OAuth Gmail batch body retrieval failed"
        )
        return error_response(
            "Could not retrieve email bodies.",
            503,
        )


@app.route("/api/poc1/emails/<email_id>", methods=["GET"])
def get_poc1_email_content(email_id):
    user_id = authenticated_mail_user()

    if not user_id:
        return error_response("Please sign in to SmartMail.", 401)

    try:
        email_data = fetch_email_content_for_user(
            user_id,
            email_id,
        )

        if not email_data:
            return error_response("Email not found.", 404)

        return jsonify({
            "success": True,
            "poc": "POC 1 - Email Read and Unread",
            "email": email_data,
        })

    except Exception:
        logger.exception(
            "POC1 OAuth Gmail email detail fetch failed"
        )
        return error_response(
            "Could not fetch the selected email.",
            503,
        )


# ---------------------------------------------------------
# POC 2 - SPAM AND HAM DETECTION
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

        subject = get_request_value(data, "subject")

        body = get_request_value(
            data, "body", "email", "text", "content"
        )

        sender = get_request_value(
            data, "sender", "address", "from"
        )

        receiver = get_request_value(
            data, "receiver", "to", "receiver_email"
        )

        result = predict_poc2_email(
            subject=subject,
            body=body,
            sender=sender,
            receiver=receiver,
        )

        return jsonify({
            "success": True,
            "poc": 2,
            "name": "Spam and Ham Detection",
            **result,
        })

    except ValueError as exc:
        return error_response(str(exc), 400)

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
# POC 3 - PHISHING SECURITY ANALYSIS
# ---------------------------------------------------------

@app.route("/api/poc3/detect", methods=["POST"])
def detect_poc3_phishing():
    try:
        data = request.get_json(silent=True)

        if not isinstance(data, dict):
            return error_response(
                "Request body must be a JSON object.",
                400,
            )

        payload = {
            "sender": get_request_value(data, "sender", "address", "from"),
            "display_name": get_request_value(data, "display_name"),
            "reply_to": get_request_value(data, "reply_to"),
            "subject": get_request_value(data, "subject"),
            "body": get_request_value(data, "body", "email", "text", "content"),
            "receiver": get_request_value(data, "receiver", "to", "receiver_email"),
            "html_body": get_request_value(data, "html_body"),
            "headers": data.get("headers", {}),
            "attachments": data.get("attachments", []),
        }

        result = analyze_poc3_email(payload)

        return jsonify({
            "success": True,
            "poc": 3,
            "name": "Phishing Security Analysis",
            **result,
        })

    except ValueError as exc:
        return error_response(str(exc), 400)

    except Exception:
        logger.exception("POC3 phishing analysis failed")
        return error_response(
            "POC3 phishing analysis failed.",
            500,
        )

# ---------------------------------------------------------
# POC 6 - EMAIL FLOODING DETECTION
# FULL INBOX SUPPORT - REPORT ONLY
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

        logger.info(
            "POC6: Starting analysis of %s submitted email records.",
            len(emails),
        )

        results = analyze_email_flooding(emails)

        if not isinstance(results, list):
            raise RuntimeError(
                "POC6 detector returned an invalid result."
            )

        if len(results) != len(emails):
            raise RuntimeError(
                "POC6 result count does not match submitted email count. "
                f"Submitted: {len(emails)}, Analysed: {len(results)}."
            )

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

        logger.info(
            "POC6 completed | Submitted: %s | Analysed: %s | "
            "High: %s | Medium: %s | Low: %s",
            len(emails),
            len(results),
            high_risk,
            medium_risk,
            low_risk,
        )

        return jsonify({
            "success": True,
            "poc": 6,
            "name": "Email Flooding Detection",
            "emails_submitted": len(emails),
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
            "Email flooding detection failed."
        )


# ---------------------------------------------------------
# STARTUP
# ---------------------------------------------------------

if __name__ == "__main__":
    logger.info("============================================")
    logger.info("PHISHSENSE APP.PY - UPDATED CORS VERSION")
    logger.info("File being executed: %s", os.path.abspath(__file__))
    logger.info("Backend address: https://127.0.0.1:5000")
    logger.info("Allowed frontend origins: %s", ALLOWED_FRONTEND_ORIGINS)
    logger.info("============================================")

    cert_file = os.path.join(BASE_DIR, "localhost+1.pem")
    key_file = os.path.join(BASE_DIR, "localhost+1-key.pem")

    if not os.path.isfile(cert_file) or not os.path.isfile(key_file):
        raise FileNotFoundError(
            "Local HTTPS certificate files were not found: "
            f"{cert_file} and {key_file}"
        )

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True,
        ssl_context=(cert_file, key_file),
    )

