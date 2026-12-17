"""Lightweight feedback types for security analysis.

Database-backed feedback operations remain in the original MySQL backup.
"""

from dataclasses import dataclass
import hashlib
import json
from typing import Any


@dataclass(frozen=True)
class VerifiedRecipientFeedback:
    """Server-verified POC2 feedback bound to one owned message."""

    user_id: int
    email_id: int
    message_fingerprint: str
    recipient_reported_unwanted: bool = True
    subscription_status: str = "unknown"


def message_fingerprint(sender: Any, subject: Any, body: Any) -> str:
    """Generate a stable fingerprint for email content."""

    def normalize(value: Any) -> str:
        return str(value or "").replace("\r\n", "\n").replace("\r", "\n").strip()

    payload = json.dumps(
        [normalize(sender), normalize(subject), normalize(body)],
        ensure_ascii=False,
        separators=(",", ":"),
    )

    return hashlib.sha256(payload.encode("utf-8")).hexdigest()