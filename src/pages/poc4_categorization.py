"""Shared POC4 text preparation and output category normalization."""
from __future__ import annotations

import re
from typing import Iterable


POC4_CATEGORY_MAP = {
    "Business": "Business",
    "Customer Support": "Customer Support",
    "Events & Invitations": "Events and Invitations",
    "Events and Invitations": "Events and Invitations",
    "Finance & Bills": "Finance and Bills",
    "Finance and Bills": "Finance and Bills",
    "Job Application": "Job Application",
    "Newsletters": "Newsletter",
    "Newsletter": "Newsletter",
    "Personal": "Personal",
    "Promotions": "Promotions",
    "Reminders": "Reminders",
    "Travel & Bookings": "Travel and Bookings",
    "Travel and Bookings": "Travel and Bookings",
}
POC4_CANONICAL_CATEGORIES = (
    "Business",
    "Customer Support",
    "Events and Invitations",
    "Finance and Bills",
    "Job Application",
    "Newsletter",
    "Personal",
    "Promotions",
    "Reminders",
    "Travel and Bookings",
)

_PROMOTION_MARKER_RE = re.compile(
    r"\b(?:discounts?|offers?|promotions?|sales?|deals?|coupons?|vouchers?|"
    r"promo(?:tional)?\s+codes?|clearance|flash\s+sale|seasonal\s+sale|"
    r"new\s+(?:product|collection|service)|free\s+shipping|buy\s+one\s+get\s+one)\b",
    re.I,
)
_PROMOTION_ACTION_RE = re.compile(
    r"\b(?:shop|buy|browse|redeem|apply|subscribe|upgrade|explore|"
    r"view|discover|use\s+(?:the\s+)?(?:code|coupon|voucher))\b"
    r"(?:\s+.{0,45})?\b(?:now|today|offer|sale|deal|discount|products?|"
    r"services?|plans?|cards?|loans?|collection|code|coupon|voucher)?\b|"
    r"\b(?:shop\s+now|buy\s+now|apply\s+now|redeem\s+now|"
    r"limited[- ]time\s+offer|explore\s+(?:our\s+)?(?:plans?|offers?|products?|services?))\b",
    re.I,
)
_PROMOTION_OBJECT_RE = re.compile(
    r"\b(?:products?|services?|plans?|subscriptions?|memberships?|"
    r"cards?|loans?|accounts?|collections?|store|shop|items?|shipping)\b",
    re.I,
)
_FINANCE_TOPIC_RE = re.compile(
    r"\b(?:bank|banking|account\s+balance|account\s+statement|statement|"
    r"transaction|debit|credit|fund\s+transfer|upi|payment|bill|loan\s+payment)\b",
    re.I,
)
_FINANCE_EVENT_DETAIL_RE = re.compile(
    r"\b(?:credited|debited|transferred|payment\s+(?:received|successful|processed|due|paid)|"
    r"transaction\s+(?:alert|completed|successful|reference)|statement\s+(?:is\s+)?(?:ready|available|attached)|"
    r"balance\s+(?:is|of|available)|bill\s+(?:paid|due)|loan\s+installment|"
    r"reference\s+(?:number|no\.?|id)|amount\s+(?:paid|received|debited|credited))\b|"
    r"\b(?:₹|rs\.?|inr|\$)\s?[\d,]+(?:\.\d{1,2})?\b",
    re.I,
)
_TRANSACTIONAL_MESSAGE_RE = re.compile(
    r"\b(?:receipt|invoice|order\s+(?:confirmed|confirmation|placed)|"
    r"payment\s+(?:receipt|confirmation|successful|received)|transaction\s+alert)\b",
    re.I,
)


def clean_poc4_text(value: object) -> str:
    """Apply the POC4 training-time HTML, URL, email, and whitespace cleanup."""
    text = str(value or "")
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"https?://\S+|www\.\S+", " URL ", text)
    text = re.sub(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        " EMAIL ",
        text,
    )
    return re.sub(r"\s+", " ", text).strip()


def build_poc4_feature_text(subject: object, body: object) -> str:
    """Build the exact feature string used by POC4 training and inference."""
    clean_subject = clean_poc4_text(subject)
    clean_body = clean_poc4_text(body)
    return ((clean_subject + " ") * 5 + clean_body).strip()


def choose_poc4_body(plain_text: object, html_visible_text: object) -> str:
    """Prefer plain text, using visible HTML text only when plain text is absent."""
    plain = str(plain_text or "")
    return plain if plain.strip() else str(html_visible_text or "")


def threshold_poc4_categories(
    categories: Iterable[object], scores: Iterable[object], thresholds: Iterable[object],
) -> list[str]:
    """Return only categories whose scores meet their saved thresholds."""
    names = list(categories)
    score_values = [float(value) for value in scores]
    threshold_values = [float(value) for value in thresholds]
    count = min(len(names), len(score_values), len(threshold_values))
    selected = [
        str(names[index]) for index in range(count)
        if score_values[index] >= threshold_values[index]
    ]
    return selected


def normalize_poc4_categories(
    categories: Iterable[object], subject: object = "", body: object = "",
) -> list[str]:
    """Map artifact labels to canonical names and apply contextual finance/promo cues."""
    labels = {
        POC4_CATEGORY_MAP[str(category)]
        for category in categories
        if str(category) in POC4_CATEGORY_MAP
    }
    text = f"{subject or ''}\n{body or ''}"
    financial_event = bool(
        _FINANCE_TOPIC_RE.search(text)
        and _FINANCE_EVENT_DETAIL_RE.search(text)
    )
    promotion = bool(
        _PROMOTION_MARKER_RE.search(text)
        and _PROMOTION_ACTION_RE.search(text)
        and _PROMOTION_OBJECT_RE.search(text)
    )
    if _TRANSACTIONAL_MESSAGE_RE.search(text) and not _PROMOTION_ACTION_RE.search(text):
        promotion = False

    if financial_event:
        labels.add("Finance and Bills")
    if promotion:
        labels.add("Promotions")
        if not financial_event:
            labels.discard("Finance and Bills")

    return [category for category in POC4_CANONICAL_CATEGORIES if category in labels]
