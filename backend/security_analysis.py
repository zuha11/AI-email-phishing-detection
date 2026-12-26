"""Local, non-networked analysis for user-supplied email content."""

from __future__ import annotations

from email.utils import parseaddr
from html.parser import HTMLParser
import html
from pathlib import Path
import base64
import ipaddress
import re
from functools import lru_cache
from urllib.parse import parse_qsl, unquote, urlsplit

import joblib

from backend.feedback_repository import VerifiedRecipientFeedback, message_fingerprint
from src.pages.poc2_selected_model import (
    DECISION_THRESHOLD,
    POC2ModelError,
    REVIEW_BAND,
    _PROMO_CTA_RE,
    _PROMO_OFFER_RE,
    predict_poc2_email,
    unavailable_poc2_result,
)
from src.pages.poc4_categorization import (
    build_poc4_feature_text,
    choose_poc4_body,
    normalize_poc4_categories,
    threshold_poc4_categories,
)
from src.pages.poc3_transaction_review import assess_transaction_review


ROOT = Path(__file__).resolve().parents[1]
MODEL_DIR = ROOT / "src" / "pages"
URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"']+", re.I)
EMAIL_RE = re.compile(r"[\w.+%-]+@[\w.-]+\.[A-Za-z]{2,}")
SHORTENERS = {"bit.ly", "t.co", "tinyurl.com", "ow.ly", "is.gd", "buff.ly", "cutt.ly"}
BRAND_DOMAINS = {
    "google": {"google.com", "google.co.in", "googlemail.com"},
    "microsoft": {"microsoft.com", "outlook.com", "live.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.in"},
    "paypal": {"paypal.com"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi"},
}
RISKY_EXTENSIONS = {".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".ps1", ".hta", ".iso", ".img"}
# Small, reviewable policy knobs. They affect only the combined risk score;
# neither the frozen models nor their thresholds are recalibrated.
POC3_RULE_RISK_WEIGHTS = {
    "POC3_R2": 10, "POC3_R3": 15, "POC3_R4": 30, "POC3_R5": 25,
    "POC3_PRIZE_SCAM": 30, "POC3_FAKE_SECURITY_ALERT": 30,
    "POC3_BRAND_IMPERSONATION": 30,
    "POC3_CREDENTIAL_REQUEST_ACCOUNT_THREAT": 3,
    "POC3_OTP_HARVESTING": 3,
}
POC3_AUTH_RISK_DAMPENER = 12
POC3_MODEL_PHISHING_RISK = 20
PHISHING_RISK_THRESHOLD = 65
SPAM_RISK_CEILING = 45
POC2_R5_MAX_RISK_SCORE = 25

INBOX_PURPOSE_RULE_CODES = {
    "TRANSACTIONAL_EVENT",
    "ACCOUNT_VERIFICATION",
    "ACCOUNT_EVENT",
    "PRODUCT_ONBOARDING",
    "CERTIFICATE_NOTIFICATION",
}
INBOX_PROMO_CAMPAIGN_RE = re.compile(
    r"\b(?:newsletter|weekly\s+(?:digest|roundup|edition)|monthly\s+(?:digest|update|roundup)|"
    r"daily\s+deals|mailing\s+list|marketing\s+campaign|promotional\s+campaign|"
    r"new\s+(?:collection|products|arrivals)|latest\s+collection|seasonal\s+collection|"
    r"special\s+pricing|subscriber\s+offers|members?[- ]only\s+(?:offers?|deals?)|"
    r"product\s+recommendations|reading\s+recommendations|recommended\s+reading|"
    r"flash\s+sale|mega\s+sale|sale\s+event|"
    r"this\s+week(?:'s|\s+is)?\s+(?:picks|highlights|edition)|in\s+this\s+issue|"
    r"recommended\s+for\s+you|curated\s+(?:picks|collection|selection))\b", re.I
)
INBOX_PRODUCT_ANNOUNCEMENT_RE = re.compile(
    r"\b(?:product|feature|brand)\s+(?:update|announcement|launch|release)|"
    r"\b(?:introducing|what(?:'s|\s+is)\s+new)\b.{0,50}\b(?:product|feature|service)\b",
    re.I,
)
INBOX_SUBSCRIPTION_PLAN_RE = re.compile(
    r"\b(?:premium|paid|student|family|duo|individual)\s+(?:plan|subscription|membership)\b|"
    r"\b(?:subscription|membership)\s+(?:plan|offer|pricing)\b",
    re.I,
)
INBOX_SUBSCRIPTION_PROMO_DETAIL_RE = re.compile(
    r"\b(?:offer|offers|price|pricing|per\s+month|monthly|annual|yearly|save|discount|"
    r"trial|upgrade|benefits?)\b|(?:\$|â‚¹|\b(?:INR|USD|EUR|GBP)\b)\s*\d",
    re.I,
)
INBOX_PROMO_CTA_EXTRA_RE = re.compile(
    r"\b(?:explore\s+(?:our\s+)?offers?|view\s+(?:our\s+)?offers?|"
    r"view\s+in\s+browser|redeem(?:\s+(?:your\s+)?(?:offer|discount|code|voucher))?\s*(?:now|today)?|"
    r"claim\s+(?:your\s+)?(?:offer|deal|discount|coupon|voucher)|grab\s+(?:the\s+)?deal|"
    r"shop\s+immediately|order\s+now|book\s+now|upgrade\s+now|start\s+(?:a\s+)?free\s+trial|"
    r"free\s+shipping|new\s+arrivals|recommended\s+for\s+you|"
    r"sign\s+up\s+today|join\s+now|start\s+now|browse\s+(?:the\s+)?(?:collection|catalogue|catalog)|"
    r"discover\s+(?:the\s+)?(?:collection|latest|new)|save\s+on\s+(?:your\s+)?(?:next\s+)?(?:order|purchase)|"
    r"see\s+(?:the\s+)?(?:new\s+)?(?:collection|offers|deals))\b", re.I
)
INBOX_STRONG_OFFER_RE = re.compile(
    r"\b(?:special\s+offer|limited[- ]time\s+(?:offer|deal)|exclusive\s+(?:deal|offer)|"
    r"\d{1,2}%\s+off|save\s+\d{1,2}%|flat\s+(?:â‚¹|rs\.?|inr)\s*\d+|"
    r"(?:â‚¹|rs\.?|inr)\s*\d+\s+off|cashback|discount\s+code|coupon(?:\s+code)?|"
    r"promo(?:tion)?\s+code|voucher|flash\s+sale|mega\s+sale|daily\s+deal|"
    r"free\s+shipping|buy\s+one\s+get\s+one|bogo|offer\s+ends|sale\s+starts|"
    r"member[- ]only\s+price|members?\s+save|early[- ]access\s+sale|"
    r"exclusive\s+member\s+pricing|members?[- ]only\s+(?:deal|offer)|"
    r"subscriber[- ]only\s+(?:offer|pricing)|price\s+drop|limited\s+stock)\b", re.I
)
INBOX_NEWSLETTER_RE = re.compile(
    r"\b(?:newsletter|weekly\s+(?:digest|roundup|edition)|monthly\s+(?:digest|roundup)|"
    r"daily\s+digest|weekly\s+newsletter|monthly\s+newsletter|product\s+recommendations|"
    r"in\s+this\s+issue|this\s+week(?:'s|\s+is)?\s+(?:picks|highlights|edition)|"
    r"you\s+are\s+receiving\s+this\s+email\s+because)\b", re.I
)
INBOX_PROMO_NEWSLETTER_CATEGORY_RE = re.compile(
    r"\b(?:newsletter|weekly\s+(?:digest|roundup|edition)|monthly\s+(?:digest|roundup)|"
    r"daily\s+digest|new\s+arrivals|recommended\s+for\s+you)\b", re.I
)
INBOX_MARKETING_FOOTER_RE = re.compile(
    r"\b(?:unsubscribe|manage\s+(?:email\s+)?preferences|opt[- ]out|view\s+in\s+browser|"
    r"you\s+are\s+receiving\s+this\s+email\s+because)\b", re.I
)
INBOX_CAMPAIGN_HEADER_NAMES = {
    "feedback-id", "x-campaign", "x-campaign-id", "x-mailchimp-id",
    "x-mailgun-tag", "x-sg-id", "x-ses-message-tags",
}
INBOX_DEDICATED_MARKETING_PREFIXES = {
    "newsletter", "offers", "deals", "promotions", "promo", "marketing",
    "campaigns", "digest", "store", "shop",
}
SENDER_ROLE_LOCAL_PARTS = {
    **{name: "operational_transactional" for name in (
        "noreply", "no-reply", "alerts", "security", "billing", "receipts",
        "orders", "bookings", "notifications", "support",
    )},
    **{name: "broadcast_promotional" for name in INBOX_DEDICATED_MARKETING_PREFIXES},
}
INBOX_OPERATIONAL_RE = re.compile(
    r"\bpayment\s+(?:was\s+)?(?:successful|completed|received|confirmed)\b|"
    r"\bwe\s+(?:received|processed)\s+your\s+payment\b|"
    r"\breceipt\s+(?:for|from)\s+(?:your\s+)?(?:purchase|order|payment|transaction)\b|"
    r"\b(?:bank\s+)?transaction\s+(?:was\s+)?(?:successful|completed|confirmed)\b|"
    r"\b(?:upi|imps|neft|rtgs)\s+(?:transaction|payment)\s+(?:successful|completed|received)\b|"
    r"\border\s+(?:was\s+)?(?:confirmed|placed)\b|\bpurchase\s+(?:was\s+)?confirmed\b|"
    r"\b(?:order|package|parcel|shipment|delivery)\b.{0,80}\b(?:shipped|dispatched|out\s+for\s+delivery|delivered|tracking|awb)\b|"
    r"\b(?:shipped|dispatched|out\s+for\s+delivery|delivered)\b.{0,100}\b(?:tracking|awb|order|shipment)\b|"
    r"\b(?:tracking\s+(?:id|number)|awb)\s*[:#-]?\s*[a-z0-9-]{4,}\b|"
    r"\b(?:invoice|gst\s+invoice|billing\s+statement)\b.{0,100}\b(?:amount|total|invoice\s*(?:no|number|#)|gst)\b|"
    r"\b(?:subscription\s+renewal|subscription\s+renewed|renewal\s+(?:successful|confirmed))\b|"
    r"\bauto[- ]debit\s+(?:successful|scheduled|processed)\b|"
    r"\b(?:refund|return|replacement)\b.{0,70}\b(?:issued|processed|completed|approved|received|shipped|delivered)\b|"
    r"\b(?:issued|processed|completed|approved|received|shipped|delivered)\b.{0,70}\b(?:refund|return|replacement)\b|"
    r"\b(?:funds|money|amount)\s+(?:were\s+)?(?:credited|debited|transferred)\b|"
    r"\b(?:credited|debited)\s+to\s+your\s+(?:bank\s+)?account\b", re.I
)
INBOX_TRANSACTION_STATUS_RE = re.compile(
    r"\b(?:payment|transaction|transfer)\s+(?:was\s+)?"
    r"(?:successful|completed|received|confirmed|settled|processed|posted)\b|"
    r"\b(?:card\s+)?purchase\s+(?:was\s+)?"
    r"(?:successful|completed|confirmed|processed|recorded)\b|"
    r"\b(?:upi|imps|neft|rtgs)\s+(?:payment|transaction|transfer)\s+"
    r"(?:was\s+)?(?:successful|completed|received|confirmed|settled|processed|posted)\b|"
    r"\b(?:account\s+)?(?:was\s+)?(?:debited|credited)(?:\s+with)?\b", re.I
)
INBOX_ROUTINE_PURPOSE_EVENT_RE = re.compile(
    r"\b(?:bank|banking|account|card)\s+(?:statement|balance|transaction|debit|credit)\s+"
    r"(?:notice|alert|notification|update|summary|statement)?\b|"
    r"\b(?:order|purchase|shipment|delivery|booking|reservation|subscription|appointment)\s+"
    r"(?:was\s+)?(?:confirmed|placed|received|successful|completed|processed|dispatched|shipped|"
    r"out\s+for\s+delivery|delivered|renewed|scheduled|cancelled|refunded)\b|"
    r"\b(?:payment|transfer|refund|invoice|receipt)\s+(?:was\s+)?"
    r"(?:successful|completed|received|confirmed|processed|issued|generated|paid|credited|debited)\b|"
    r"\b(?:funds|money|amount)\s+(?:were\s+)?(?:credited|debited|transferred)\b",
    re.I,
)
INBOX_ROUTINE_PURPOSE_DETAIL_RE = re.compile(
    r"\b(?:transaction|payment|transfer|order|purchase|invoice|receipt|booking|reservation|"
    r"shipment|delivery|tracking|statement|account)\s*(?:reference|ref(?:erence)?|id|number|no\.?|#)"
    r"\s*[:#-]?\s*(?=[A-Z0-9-]*\d)[A-Z0-9][A-Z0-9-]{3,}\b|"
    r"\b(?:reference|confirmation|tracking|awb|pnr)\s*(?:id|number|no\.?|#)?\s*[:#-]?\s*"
    r"(?=[A-Z0-9-]*\d)[A-Z0-9-]{4,}\b|"
    r"\b(?:amount|total|balance)\s*(?:is|:|=|of)?\s*(?:INR|USD|EUR|GBP|Rs\.?|\$|â‚¹)?\s*\d[\d,]*(?:\.\d{2})?\b|"
    r"\b(?:billing\s+period|statement\s+period|due\s+date|delivery\s+date|departure|arrival|itinerary)\b",
    re.I,
)
INBOX_ACCOUNT_EVENT_RE = re.compile(
    r"\b(?:one[- ]time\s+password|otp|verification\s+code|security\s+code)\b|"
    r"\b(?:verify|confirm)\b.{0,60}\b(?:email(?:\s+address)?|account|registration)\b|"
    r"\b(?:certificate|certification)\b.{0,80}\b(?:ready|available|issued|attached|download)\b|"
    r"\b(?:new\s+match|profile\s+activity|account\s+(?:updated|activity)|"
    r"password\s+(?:was\s+)?changed|security\s+alert|sign[- ]in\s+alert)\b", re.I
)
INBOX_THREAT_CONFLICT_RE = re.compile(
    r"\b(?:account|profile|access)\s+(?:has\s+been\s+|was\s+)?"
    r"(?:suspended|locked|disabled|compromised|restricted|will\s+be\s+closed)\b", re.I
)
INBOX_FINANCIAL_ACTION_CONTEXT_RE = re.compile(
    r"\b(?:bank(?:ing)?|upi|imps|neft|rtgs|payment|transaction|debit(?:ed)?|credit(?:ed)?|"
    r"card|refund|beneficiar(?:y|ies)|account)\b", re.I,
)
INBOX_BOOKING_SUBJECT_RE = re.compile(
    r"\b(?:flight|train|rail|bus|hotel|travel)\s+(?:booking|reservation|ticket|itinerary)|"
    r"\b(?:booking|reservation|e-ticket)\s+(?:confirmation|confirmed|details)|"
    r"\bpnr\b|\badmit\s+card\b|\bhall\s+ticket\b", re.I
)
INBOX_BOOKING_STATUS_RE = re.compile(
    r"\b(?:booking|reservation|ticket|itinerary)\b.{0,80}\b(?:confirmed|complete|issued|ready|available)\b|"
    r"\b(?:confirmed|issued|ready|available)\b.{0,80}\b(?:booking|reservation|ticket|itinerary)\b", re.I
)
INBOX_BOOKING_DETAIL_RE = re.compile(
    r"\b(?:pnr|booking\s*(?:reference|ref|id|number|no\.?|#)|e[- ]ticket|itinerary|"
    r"seat\s*(?:number|no\.?|#)|check[- ]in|departure|arrival|from\s+.{2,40}\s+to\s+)\b|"
    r"\b\d{1,2}\s+[A-Z][a-z]{2,8}\s+20\d{2}\b", re.I
)
INBOX_BILL_TYPE_RE = re.compile(
    r"\b(?:utility|electricity|power|water|gas|broadband|mobile|telephone|internet)\s+bill\b|"
    r"\b(?:tax|salary|payslip|pay\s+slip|subscription)\s+(?:receipt|invoice|statement|notice)\b|"
    r"\b(?:invoice|bill|payslip|pay\s+slip)\b", re.I
)
INBOX_ISSUED_BILL_RE = re.compile(
    r"\b(?:issued|generated|available|attached|paid|due|received|processed|credited)\b", re.I
)
INBOX_BILL_DETAIL_RE = re.compile(
    r"\b(?:invoice|bill|account|consumer|customer|service|reference)\s*(?:number|no\.?|#|id)?\s*[:#-]?\s*"
    r"(?=[A-Z0-9-]*\d)[A-Z0-9][A-Z0-9-]{3,}\b|"
    r"\b(?:billing\s+period|for\s+the\s+period|due\s+date|pay\s+by)\b|"
    r"\b(?:amount|total|net\s+pay|gross\s+pay)\s*(?:due|paid|credited|is|of|:|=)?\s*"
    r"(?:INR|USD|EUR|GBP|Rs\.?|â‚¹|\$)?\s*\d[\d,]*(?:\.\d{2})?\b|"
    r"\b(?:account|a/c)\s+(?:ending|xx|\*{2})\s*\d{2,}\b", re.I
)
INBOX_ACADEMIC_SUBJECT_RE = re.compile(
    r"\b(?:exam(?:ination)?(?:\s+(?:timetable|schedule|result|notice|duty|assignment))?|"
    r"admit\s+card|hall\s+ticket|institutional\s+circular|university\s+circular|"
    r"internal\s+assessment|attendance\s+(?:notice|update|report)|invigilation\s+(?:duty|assignment)|"
    r"course\s+(?:registration|completion|assignment|notice)|marks\s+(?:card| à²ªà³à²°à²•à²Ÿ|update|result)|"
    r"semester\s+(?:schedule|result|notice)|admission\s+(?:notice|update)|affiliation\s+(?:notice|update)|"
    r"examination\s+remuneration|internship\s+(?:update|interview)|interview\s+(?:schedule|invitation)|"
    r"job\s+offer|meeting\s+invitation)\b", re.I
)
INBOX_ACADEMIC_STATUS_RE = re.compile(
    r"\b(?:scheduled|published|available|issued|confirmed|invited|shortlisted|selected|offered|completed)\b", re.I
)
INBOX_ACADEMIC_DETAIL_RE = re.compile(
    r"\b(?:on\s+\d{1,2}[/-]\d{1,2}(?:[/-]\d{2,4})?|\d{1,2}\s+[A-Z][a-z]{2,8}\s+20\d{2}|"
    r"at\s+\d{1,2}(?::\d{2})?\s*(?:am|pm)?|venue|room|campus|roll\s*(?:number|no\.?|#)|"
    r"candidate\s+id|position|role|agenda|calendar\s+invite|join\s+meeting|course\s+code|"
    r"semester\s+(?:\d+|[A-Z0-9-]+)|subject\s+(?:code|name)|assessment\s+(?:date|period)|"
    r"duty\s+(?:date|slot)|student\s+id|faculty\s+meeting|examination\s+center)\b", re.I
)
INBOX_ACCOUNT_COMPLETION_RE = re.compile(
    r"\b(?:password\s+(?:was\s+)?(?:reset|changed)|reset\s+(?:was\s+)?completed|"
    r"account\s+(?:was\s+)?verified|email\s+(?:address\s+)?verified|"
    r"new\s+sign[- ]in|signed\s+in\s+to\s+your\s+account|login\s+(?:was\s+)?successful)\b", re.I
)
INBOX_EVENT_CONTEXT_RE = re.compile(
    r"\b(?:\d{1,2}[/-]\d{1,2}(?:[/-]\d{2,4})?|\d{1,2}:\d{2}|"
    r"today\s+at|yesterday\s+at|from\s+(?:a\s+)?new\s+device|device\s+named|"
    r"location|session|reference\s*(?:id|number|#)?\s*[:#-]?\s*[A-Z0-9-]{4,}|"
    r"confirmation\s+(?:number|code|id)|"
    r"(?:certificate|credential)\s*(?:id|number|no\.?|#)\s*[:#-]?\s*[A-Z0-9-]{4,})\b", re.I
)
INBOX_CORRESPONDENCE_RE = re.compile(
    r"\b(?:replying\s+to|following\s+up\s+on|as\s+we\s+discussed|"
    r"thanks\s+for\s+(?:your\s+)?(?:message|note|call)|you\s+asked\s+me|"
    r"thanks\s+for\s+(?:the\s+)?(?:update|information|document)|per\s+our\s+(?:call|conversation)|"
    r"following\s+our\s+(?:call|conversation|meeting)|you\s+asked\s+me|"
    r"attached\s+is\s+the\s+(?:draft|document|report)|our\s+meeting\s+is|"
    r"i(?:'|â€™)ll\s+send\s+(?:you\s+)?(?:the\s+)?(?:draft|document|details)|"
    r"could\s+we\s+(?:meet|discuss|review)|let\s+me\s+know\s+what\s+works)\b", re.I
)
INBOX_CORRESPONDENCE_CONTEXT_RE = re.compile(
    r"\b(?:talk\s+soon|see\s+you|next\s+week|this\s+week|meeting|call|"
    r"project|draft|document|report|follow[- ]up|reply|attachment|agenda|"
    r"lunch|dinner|weekend|family|class|team|work|schedule|conversation|update|"
    r"shared\s+file|review\s+notes|next\s+steps)\b", re.I
)
INBOX_REPLY_CONTENT_RE = re.compile(
    r"\b(?:thanks\s+for\s+(?:the\s+)?(?:update|details|document)|"
    r"as\s+discussed|per\s+our\s+(?:call|conversation)|"
    r"following\s+our\s+(?:call|meeting)|here\s+(?:is|are)\s+the\s+(?:draft|document|details)|"
    r"i(?:'|â€™)ll\s+(?:send|share|review|update)|could\s+you\s+(?:review|confirm|send)|"
    r"let\s+me\s+know\s+what\s+works|attached\s+is)\b", re.I
)
INBOX_DELIVERED_CODE_RE = re.compile(
    r"\b(?:your\s+)?(?:login|verification|security|one[- ]time|sign[- ]in)\s+"
    r"(?:code|password|passcode)\s*(?:is|:|-)\s*\d{4,8}\b|"
    r"\b\d{4,8}\b.{0,45}\b(?:valid\s+for|use\s+(?:this\s+)?code\s+to\s+(?:sign\s+in|log\s+in|verify))\b|"
    r"\b(?:otp|one[- ]time\s+(?:password|code)|verification\s+code)\b"
    r".{0,45}\b(?:expires?|valid\s+for)\b.{0,30}\b\d{1,3}\s*(?:minutes?|mins?|hours?)\b",
    re.I,
)
INBOX_AUTH_CODE_TERM_RE = re.compile(
    r"\b(?:otp|one[- ]time\s+(?:password|code)|verification\s+code|security\s+code|"
    r"login\s+code|sign[- ]in\s+code|authentication\s+code|two[- ]factor\s+code|2fa\s+code|"
    r"passcode|temporary\s+(?:login\s+)?code|email\s+verification\s+code|"
    r"mobile\s+verification\s+code|two[- ]step\s+verification\s+code)\b",
    re.I,
)
INBOX_AUTH_CODE_EVENT_RE = re.compile(
    r"\b(?:otp|one[- ]time\s+(?:password|code)|verification\s+code|security\s+code|"
    r"login\s+code|sign[- ]in\s+code|authentication\s+code|two[- ]factor\s+code|2fa\s+code|"
    r"passcode|temporary\s+(?:login\s+)?code|email\s+verification\s+code|"
    r"mobile\s+verification\s+code|two[- ]step\s+verification\s+code)\b"
    r"[^.!?\n]{0,70}\b(?:is\s*[:#-]?\s*\d{4,8}|sent|delivered|issued|generated|expires?|"
    r"valid\s+for|to\s+(?:sign|log)\s+in|to\s+verify|use\s+(?:this\s+)?code)\b|"
    r"\b(?:we|the service|the app)\s+(?:have\s+)?(?:sent|delivered|issued|generated)\b"
    r"[^.!?\n]{0,55}\b(?:otp|one[- ]time\s+(?:password|code)|verification\s+code|"
    r"security\s+code|login\s+code|sign[- ]in\s+code|authentication\s+code|2fa\s+code|"
    r"passcode|temporary\s+(?:login\s+)?code|email\s+verification\s+code|"
    r"mobile\s+verification\s+code|two[- ]step\s+verification\s+code)\b",
    re.I,
)
INBOX_AUTH_CODE_DELIVERY_EVENT_RE = re.compile(
    r"\b(?:otp|one[- ]time\s+(?:password|code)|verification\s+code|security\s+code|"
    r"login\s+code|sign[- ]in\s+code|authentication\s+code|two[- ]factor\s+code|2fa\s+code|"
    r"passcode|temporary\s+(?:login\s+)?code|email\s+verification\s+code|"
    r"mobile\s+verification\s+code|two[- ]step\s+verification\s+code)\b"
    r"[^.!?\n]{0,45}\b(?:was|has\s+been|is)\s+(?:sent|delivered|issued|generated)\b|"
    r"\b(?:we|the\s+(?:service|app|system))\s+(?:have\s+)?"
    r"(?:sent|delivered|issued|generated)\b[^.!?\n]{0,55}\b"
    r"(?:otp|one[- ]time\s+(?:password|code)|verification\s+code|security\s+code|"
    r"login\s+code|sign[- ]in\s+code|authentication\s+code|two[- ]factor\s+code|2fa\s+code|"
    r"passcode|temporary\s+(?:login\s+)?code|email\s+verification\s+code|"
    r"mobile\s+verification\s+code|two[- ]step\s+verification\s+code)\b",
    re.I,
)
INBOX_EXPLICIT_AUTH_FLOW_RE = re.compile(
    r"\b(?:password\s+(?:reset|recovery)|reset\s+(?:your\s+)?password|"
    r"account\s+recovery|recover\s+your\s+account|account\s+activation|"
    r"activate\s+your\s+account|two[- ]factor\s+authentication|2fa\s+authentication|"
    r"email(?:\s+address)?\s+verification|phone(?:\s+number)?\s+verification|"
    r"verify\s+(?:your\s+)?(?:email(?:\s+address)?|phone(?:\s+number)?|mobile(?:\s+number)?|"
    r"identity|account|registration)|confirm\s+(?:your\s+)?(?:email(?:\s+address)?|"
    r"phone(?:\s+number)?|mobile(?:\s+number)?|account\s+registration))\b",
    re.I,
)
INBOX_GENERIC_ACCOUNT_VERIFY_RE = re.compile(
    r"\b(?:verify|verification|confirm|confirmation)\b.{0,45}\b(?:account|profile)\b|"
    r"\b(?:account|profile)\b.{0,45}\b(?:verify|verification|confirm|confirmation)\b",
    re.I,
)
INBOX_LOW_INFORMATION_RE = re.compile(
    r"\b(?:please\s+see\s+(?:the\s+)?(?:attached\s+)?(?:information|update|details)\s*(?:below)?|"
    r"please\s+review\s+(?:the\s+)?update|"
    r"(?:your\s+requested\s+)?update\s+is\s+ready|"
    r"please\s+review\s+the\s+attached\s+update)\b",
    re.I,
)
INBOX_COMMERCE_LIFECYCLE_RE = re.compile(
    r"\b(?:refund|return|replacement|exchange)\b.{0,70}\b"
    r"(?:issued|processed|completed|approved|received|shipped|delivered|ready)\b|"
    r"\b(?:issued|processed|completed|approved|received|shipped|delivered|ready)\b"
    r".{0,70}\b(?:refund|return|replacement|exchange)\b",
    re.I,
)
INBOX_COMMERCE_DETAIL_RE = re.compile(
    r"\b(?:order|refund|return|replacement|exchange|transaction|reference|claim|case|tracking)\s*"
    r"(?:id|number|no\.?|reference|ref\.?|#)?\s*[:#-]?\s*"
    r"(?=[A-Z0-9-]*\d)[A-Z0-9][A-Z0-9-]{3,}\b|"
    r"\b(?:amount|total|item|product|account\s+ending)\b\s*(?:is|:|=)?\s*"
    r"(?:INR|USD|EUR|GBP|Rs\.?|\$)?\s*\d[\d,]*(?:\.\d{2})?\b",
    re.I,
)
INBOX_ACCOUNT_CORROBORATION_RE = re.compile(
    r"\b(?:verification|security|login|sign[- ]in)\s+(?:code|notice|alert)\b|"
    r"\b(?:account|email|profile)\s+(?:was\s+)?(?:verified|activated|created|updated)\b|"
    r"\b(?:welcome|registration)\s+(?:is\s+)?(?:complete|confirmed)\b",
    re.I,
)
INBOX_EXPLICIT_UNSOLICITED_RE = re.compile(
    r"\b(?:never\s+subscribed|did\s+not\s+subscribe|not\s+requested|without\s+permission|"
    r"added\s+without\s+consent|unsolicited\s+message)\b", re.I,
)
INBOX_SUPPORT_CASE_RE = re.compile(
    r"\b(?:customer\s+)?(?:support|service|help[- ]desk)\s+(?:case|ticket|request)\b|"
    r"\b(?:case|ticket|request)\s+(?:was\s+)?(?:created|opened|updated|assigned|resolved|closed|received)\b",
    re.I,
)
INBOX_SUPPORT_CASE_DETAIL_RE = re.compile(
    r"\b(?:case|ticket|request)\s*(?:id|number|no\.?|reference|ref\.?|#)\s*[:#-]?\s*"
    r"[A-Z0-9][A-Z0-9-]{3,}\b|"
    r"\b(?:support|service)\s+(?:case|ticket|request)\s+(?:status|update|response|resolution)\b",
    re.I,
)


def _corroborated_primary_purpose(text: str, *, cross_field: bool = False) -> bool:
    """Require a described event plus a concrete detail.

    Purpose recognition may combine subject and body evidence.  The analyzer
    stores those fields separated by a newline, which bounded ``.`` patterns
    do not cross.  Callers that are evaluating purpose can opt into a
    whitespace-normalized view; security/action checks keep the legacy view.
    """
    if cross_field:
        text = " ".join(str(text or "").split())
    return bool(
        (INBOX_BOOKING_SUBJECT_RE.search(text)
         and INBOX_BOOKING_STATUS_RE.search(text)
         and INBOX_BOOKING_DETAIL_RE.search(text))
        or (INBOX_BILL_TYPE_RE.search(text)
            and INBOX_ISSUED_BILL_RE.search(text)
            and INBOX_BILL_DETAIL_RE.search(text))
        or (INBOX_TRANSACTION_STATUS_RE.search(text)
            and INBOX_BILL_DETAIL_RE.search(text))
        or (INBOX_COMMERCE_LIFECYCLE_RE.search(text)
            and INBOX_COMMERCE_DETAIL_RE.search(text))
        or (INBOX_ACADEMIC_SUBJECT_RE.search(text)
            and INBOX_ACADEMIC_STATUS_RE.search(text)
            and INBOX_ACADEMIC_DETAIL_RE.search(text))
        or (INBOX_ACCOUNT_COMPLETION_RE.search(text)
            and INBOX_EVENT_CONTEXT_RE.search(text))
        or (INBOX_ACCOUNT_CORROBORATION_RE.search(text)
            and INBOX_EVENT_CONTEXT_RE.search(text))
        or (INBOX_CORRESPONDENCE_RE.search(text)
            and INBOX_ACADEMIC_DETAIL_RE.search(text))
        or (INBOX_CORRESPONDENCE_RE.search(text)
            and INBOX_CORRESPONDENCE_CONTEXT_RE.search(text))
        or (
            cross_field
            and INBOX_SUPPORT_CASE_RE.search(text)
            and INBOX_SUPPORT_CASE_DETAIL_RE.search(text)
        )
    )


def _is_authentication_verification_message(subject: str, body: str) -> bool:
    """Recognize an actual authentication workflow, not incidental OTP/verify wording."""
    combined_text = f"{subject or ''}\n{body or ''}"
    has_auth_code_term = bool(INBOX_AUTH_CODE_TERM_RE.search(combined_text))
    code_event = bool(
        has_auth_code_term
        and (INBOX_DELIVERED_CODE_RE.search(combined_text)
             or INBOX_AUTH_CODE_EVENT_RE.search(combined_text))
    )
    protective_code_notice = bool(
        has_auth_code_term
        and re.search(
            r"\b(?:do\s+not|don't|never|will\s+never)\s+(?:share|disclose|tell|give)\b|"
            r"\bnever\s+ask(?:s|ed)?\s+(?:you\s+)?(?:to\s+)?(?:share|disclose)\b|"
            r"\bwill\s+never\s+(?:ask|request)\b[^.!?\n]{0,45}\b(?:you\s+)?to\s+(?:share|disclose)\b",
            combined_text, re.I,
        )
    )
    explicit_flow = bool(INBOX_EXPLICIT_AUTH_FLOW_RE.search(combined_text))

    # Generic account-verification language in a clearly promotional message
    # may describe a feature. Only treat it as an authentication workflow when
    # it is accompanied by a code event or a more specific email/phone/reset flow.
    generic_account_verify = bool(INBOX_GENERIC_ACCOUNT_VERIFY_RE.search(combined_text))
    specific_flow = bool(re.search(
        r"\b(?:email(?:\s+address)?|phone(?:\s+number)?|mobile(?:\s+number)?|"
        r"password\s+(?:reset|recovery)|account\s+recovery|account\s+activation|"
        r"two[- ]factor|2fa|one[- ]time|verification\s+code|otp)\b",
        combined_text, re.I,
    ))
    promotional_context = bool(
        INBOX_NEWSLETTER_RE.search(combined_text)
        or INBOX_PROMO_CAMPAIGN_RE.search(combined_text)
        or INBOX_STRONG_OFFER_RE.search(combined_text)
        or INBOX_PRODUCT_ANNOUNCEMENT_RE.search(combined_text)
    )
    if generic_account_verify and promotional_context and not code_event and not specific_flow:
        explicit_flow = False
    return code_event or explicit_flow


def _is_ordinary_otp_delivery(subject: str, body: str) -> bool:
    """Require specific evidence that an authentication code was delivered."""
    combined_text = f"{subject or ''}\n{body or ''}"
    return bool(
        INBOX_AUTH_CODE_TERM_RE.search(combined_text)
        and (
            INBOX_DELIVERED_CODE_RE.search(combined_text)
            or INBOX_AUTH_CODE_DELIVERY_EVENT_RE.search(combined_text)
        )
    )


def _has_affirmative_credential_disclosure_request(text: str) -> bool:
    """Detect affirmative credential requests for POC3 evidence and routing.

    Protective, negated, quoted, and educational instructions are not requests
    made to the recipient to disclose credentials.
    """
    for line in (text or "").splitlines():
        if line.lstrip().startswith(">"):
            continue
        for match in _CREDENTIAL_REQUEST_RE.finditer(line):
            action = re.search(
                r"\b(?:reply\s+with|send|share|provide|enter|confirm|submit|"
                r"email\s+us|tell\s+us|disclose)\b", match.group(0), re.I,
            )
            action_start = match.start() + (action.start() if action else 0)
            prefix = line[max(0, action_start - 85):action_start]
            negated_action = re.search(
                r"\b(?:do\s+not|don't|never|will\s+not|won't|will\s+never)"
                r"(?:\s+(?:ask|request)(?:\s+(?:you|users?|the\s+recipient))?\s+to)?\s*$",
                prefix, re.I,
            )
            if negated_action:
                continue
            if _EDUCATIONAL_CREDENTIAL_CONTEXT_RE.search(prefix):
                continue
            return True
    return False


class LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[dict[str, str]] = []
        self._current: dict[str, str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "a":
            values = dict(attrs)
            href = values.get("href") or ""
            self._current = {"url": href.strip(), "display_text": ""} if href else None

    def handle_data(self, data: str) -> None:
        if self._current is not None:
            self._current["display_text"] += data

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._current is not None:
            self._current["display_text"] = re.sub(r"\s+", " ", self._current["display_text"]).strip()
            self.links.append(self._current)
            self._current = None


class VisibleTextParser(HTMLParser):
    """Extract visible HTML text while excluding executable/style content."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._hidden_depth = 0

    def handle_starttag(self, tag: str, _attrs: list[tuple[str, str | None]]) -> None:
        if tag.casefold() in {"script", "style", "head", "title", "noscript"}:
            self._hidden_depth += 1

    def handle_endtag(self, tag: str) -> None:
        if tag.casefold() in {"script", "style", "head", "title", "noscript"} and self._hidden_depth:
            self._hidden_depth -= 1

    def handle_data(self, data: str) -> None:
        if not self._hidden_depth:
            self.parts.append(data)


_FREE_WEBMAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "yahoo.com", "ymail.com", "outlook.com",
    "hotmail.com", "live.com", "aol.com", "proton.me", "protonmail.com",
    "icloud.com", "gmx.com", "mail.com",
}
_ACTION_REQUEST_RE = re.compile(r"\b(?:verify|log\s*in|sign\s*in|update|confirm|unlock|restore|activate|review|cancel|stop)\b", re.I)
_R2_SECURITY_SENSITIVE_ACTION_RE = re.compile(
    r"\b(?:verify|confirm|log\s*in|sign\s*in|update|review|reset|restore|unlock|"
    r"reactivate|secure|change|submit|provide|enter)\b[^.!?\n]{0,80}\b"
    r"(?:your\s+)?(?:account|profile|login|sign[- ]?in|password|passcode|"
    r"credentials?|verification\s+code|one[- ]time\s+code|otp|pin|"
    r"identity|personal\s+information|bank(?:ing)?\s+details|payment\s+details|"
    r"transaction|billing|financial\s+details)\b|"
    r"\b(?:your\s+)?(?:account|profile|login|sign[- ]?in|password|passcode|"
    r"credentials?|verification\s+code|one[- ]time\s+code|otp|pin|identity|"
    r"personal\s+information|bank(?:ing)?\s+details|payment\s+details|"
    r"transaction|billing|financial\s+details)\b"
    r"[^.!?\n]{0,80}\b(?:verify|confirm|log\s*in|sign\s*in|update|review|reset|"
    r"restore|unlock|reactivate|secure|change|submit|provide|enter)\b",
    re.I,
)
_R2_DIRECTION_RE = re.compile(
    r"\b(?:please|kindly|click|tap|open|visit|follow|select|go\s+to|continue\s+to|"
    r"you\s+(?:must|need\s+to|should|are\s+required\s+to)|action\s+required)\b|"
    r"\b(?:your|the)\s+(?:account|profile|security|payment|transaction|billing|"
    r"password|credentials|identity|document|record|mailbox|email)\b",
    re.I,
)
_R2_REFERENCE_RE = re.compile(r"\[(\d{1,3})\]")
_R2_FOOTER_START_RE = re.compile(
    r"\b(?:unsubscribe|privacy\s+policy|confidentiality\s+(?:notice|note)|"
    r"email\s+disclaimer|this\s+email\s+has\s+been\s+checked\s+for\s+viruses|"
    r"please\s+do\s+not\s+reply|do\s+not\s+reply\s+to\s+this\s+email|"
    r"all\s+rights\s+reserved|copyright)\b",
    re.I,
)
_INSTITUTIONAL_CONTEXT_RE = re.compile(
    r"\b(?:bank(?:ing)?|university|college|school|payroll|tax|government|"
    r"account\s+security|security\s+team|it\s+department|administrator|official\s+account)\b", re.I
)
_PRIZE_CLAIM_RE = re.compile(
    r"\b(?:you(?:'ve|\s+have)\s+won|congratulations.{0,50}\bwon\b|"
    r"(?:winner|winning)\s+(?:of|for)|won\s+(?:a|an|the)\s+|"
    r"win(?:ning)?\s+(?:a|an|the)?\s*(?:cash\s+)?(?:prize|reward|voucher|gift\s+card)|"
    r"free\s+(?:iphone|smartphone|laptop|gift\s+card)|"
    r"(?:cash\s+)?(?:prize|reward)|lottery\s+(?:win|winner|winnings)|"
    r"spin[- ]the[- ]wheel.{0,80}\b(?:prize|reward|cash|iphone|voucher|win|winner)\b|"
    r"(?:gift\s+)?voucher\s+(?:claim|award|winner)|reward\s+(?:claim|winner|awaits))\b", re.I
)
_PRIZE_ACTION_RE = re.compile(r"\b(?:claim|redeem|collect|unlock|release)\b", re.I)
_UNEXPECTED_PRIZE_CLAIM_RE = re.compile(
    r"\b(?:you(?:'ve|\s+have)\s+(?:been\s+)?(?:selected|chosen)|"
    r"you(?:'ve|\s+have)\s+won|selected\s+(?:as\s+)?(?:a\s+)?winner|"
    r"congratulations.{0,50}\bwon\b|randomly\s+selected\s+(?:as\s+)?(?:a\s+)?winner)\b",
    re.I,
)
_PRIOR_PRIZE_PARTICIPATION_RE = re.compile(
    r"\b(?:you\s+(?:entered|participated)|after\s+(?:you\s+)?(?:entered|participated)|"
    r"thanks\s+for\s+(?:entering|participating)|thank\s+you\s+for\s+(?:entering|participating)|"
    r"following\s+your\s+(?:entry|participation)|your\s+(?:contest|competition|raffle|sweepstakes)\s+entry|"
    r"contest\s+you\s+entered|competition\s+you\s+entered)\b",
    re.I,
)
_PRIZE_LINK_CONTEXT_RE = re.compile(
    r"\b(?:claim|redeem|collect|prize|reward|winner|giveaway|sweepstakes|spin|"
    r"identity|verify|verification)\b",
    re.I,
)
_NON_ACTION_LINK_LABEL_RE = re.compile(
    r"\b(?:unsubscribe|privacy(?:\s+policy)?|terms(?:\s+and\s+conditions)?|"
    r"manage\s+(?:your\s+)?preferences|view\s+(?:this\s+)?(?:email|message)\s+online|"
    r"view\s+in\s+(?:a\s+)?browser)\b",
    re.I,
)
_PRIZE_FEE_RE = re.compile(
    r"\b(?:pay|send|transfer|deposit)\b.{0,50}\b(?:fee|tax|charge|processing|delivery)\b|"
    r"\b(?:fee|tax|charge|processing|delivery)\b.{0,50}\b(?:pay|send|transfer|deposit)\b", re.I
)
_PRIZE_IDENTITY_REQUIRED_RE = re.compile(
    r"\b(?:to|before|in\s+order\s+to)\s+(?:claim|redeem|collect|receive|release)\b"
    r"[\s\S]{0,140}\b(?:verify|confirm|prove)\s+(?:your\s+)?identity\b|"
    r"\b(?:verify|confirm|prove)\s+(?:your\s+)?identity\b[\s\S]{0,140}"
    r"\b(?:to|before)\s+(?:claim|redeem|collect|receive|release)\b|"
    r"\bidentity\s+(?:verification|check)\b[\s\S]{0,80}"
    r"\b(?:required|must|need(?:ed)?\s+to|necessary)\b[\s\S]{0,80}"
    r"\b(?:claim|redeem|collect|receive|release)\b",
    re.I,
)
_ACCOUNT_SECURITY_THREAT_RE = re.compile(
    r"\b(?:unusual|suspicious|unrecognized|unknown)\s+(?:sign[- ]?in|login|access)|"
    r"\b(?:access|sign[- ]?in|login)\s+(?:will\s+be\s+)?(?:suspended|blocked|disabled|restricted|locked)\b|"
    r"\b(?:account|mailbox|profile)\s+(?:(?:has\s+been|was|will\s+be|is)\s+)?"
    r"(?:suspended|blocked|disabled|locked|restricted|closed)|"
    r"\b(?:immediate|urgent)\s+(?:account\s+)?(?:verification|security\s+action)\b", re.I
)
_CREDENTIAL_HANDOFF_RE = re.compile(
    r"\b(?:reply\s+with|send|share|provide|email\s+us|tell\s+us|text\s+us|"
    r"disclose\s+(?:to\s+us|to\s+our)|(?:otp|one[- ]time\s+(?:password|code)|pin|cvv|"
    r"password|passcode|credentials|login\s+details|card\s+(?:number|details)|bank\s+details)"
    r"[^.!?\n]{0,45}\b(?:to\s+us|with\s+us|by\s+reply(?:ing)?|via\s+email)\b)\b", re.I
)
_STRONG_DECEPTIVE_URL_RE = re.compile(
    r"displayed link text points to a different domain|"
    r"url contains user-info|url uses a direct ip address|"
    r"url contains an idn/punycode hostname", re.I
)
_CREDENTIAL_REQUEST_RE = re.compile(
    r"\b(?:share|send|provide|enter|confirm|submit|reply\s+with|email\s+us|tell\s+us)\b"
    r"[^.!?\n]{0,70}\b(?:otp|one[- ]time\s+(?:password|code)|pin|cvv|password|passcode|"
    r"credentials|login\s+details|card\s+(?:number|details)|bank\s+details)\b|"
    r"\b(?:otp|one[- ]time\s+(?:password|code)|pin|cvv|password|passcode|credentials|"
    r"login\s+details|card\s+(?:number|details)|bank\s+details)\b[^.!?\n]{0,70}"
    r"\b(?:share|send|provide|enter|confirm|submit|reply\s+with|email\s+us|tell\s+us)\b", re.I
)
_NEGATED_CREDENTIAL_REQUEST_RE = re.compile(
    r"\b(?:do\s+not|don't|never|will\s+not|won't|will\s+never)"
    r"(?:\s+ask\s+you\s+to)?\s*$", re.I
)
_EDUCATIONAL_CREDENTIAL_CONTEXT_RE = re.compile(
    r"\b(?:for\s+example|example:|training|awareness|educational|attackers?|scammers?|"
    r"fraudsters?|phishing\s+messages?|malicious\s+emails?)\b[^.!?\n]{0,80}$", re.I
)
_ADDITIONAL_SENSITIVE_DATA_RE = re.compile(
    r"\b(?:passwords?|passcodes?|(?:upi|bank(?:ing)?)\s+pins?|pins?|cvv|cvc|"
    r"card\s+(?:security\s+code|number|details)|full\s+card\s+details|"
    r"online\s+banking\s+(?:credentials|details|password|login)|bank\s+(?:login\s+)?credentials|"
    r"bank\s+details|login\s+details|credentials|recovery\s+codes?|backup\s+codes?|"
    r"authentication\s+backup\s+codes?|authenticator\s+(?:backup|recovery)\s+codes?|"
    r"full\s+card\s+(?:number|details)|identity\s+(?:information|details|documents?|number)|"
    r"government\s+id|national\s+id|social\s+security\s+(?:number|details)|tax\s+id|"
    r"date\s+of\s+birth|personal\s+(?:identity|identifying)\s+information|"
    r"(?:additional|confidential)\s+account\s+(?:information|details)|"
    r"account\s+(?:information|details))\b", re.I,
)
_SENSITIVE_REQUEST_ACTION_RE = re.compile(
    r"\b(?:please\s+)?(?:share|send|provide|enter|input|type|confirm|submit|disclose|upload|"
    r"reply\s+with|email\s+us|tell\s+us)\b", re.I,
)
_DIRECT_SENSITIVE_ITEM_REQUEST_RE = re.compile(
    r"\b(?:request(?:s|ed)?|ask(?:s|ed)?(?:\s+(?:you|the\s+recipient))?)"
    r"\s+(?:to\s+)?(?:(?:your|the|a|an|for)\s+){0,2}$", re.I,
)
_PHONE_UNBLOCK_RE = re.compile(
    r"\b(?:call|contact|phone|text)\b[^\n]{0,80}\b(?:\+?\d[\d ().-]{6,}\d)\b[^\n]{0,100}"
    r"\b(?:urgent|immediately|unblock|restore|unlock|suspend|suspended|blocked)\b|"
    r"\b(?:urgent|immediately|unblock|restore|unlock|suspend|suspended|blocked)\b[^\n]{0,100}"
    r"\b(?:call|contact|phone|text)\b[^\n]{0,80}\b(?:\+?\d[\d ().-]{6,}\d)\b", re.I
)
_PUBLIC_SUFFIX_PAIRS = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.in", "com.br", "co.nz", "co.za"}
# SendGrid documents its default click-tracking links on ct.sendgrid.net under
# /ls/. Keep this allow-signature intentionally narrow: an arbitrary third-
# party host is not evidence that a destination is an ESP tracking endpoint.
_VERIFIED_ESP_TRACKING_HOST_PATHS = {"ct.sendgrid.net": ("/ls/",)}


def _organization_domain(domain: str) -> str:
    labels = [part for part in (domain or "").casefold().split(".") if part]
    if len(labels) < 2:
        return ""
    suffix = ".".join(labels[-2:])
    return ".".join(labels[-3:]) if suffix in _PUBLIC_SUFFIX_PAIRS and len(labels) >= 3 else suffix


def _same_organization(domain: str, organization: str) -> bool:
    candidate = _organization_domain(domain)
    return bool(candidate and organization and candidate == organization)


_URL_LITERAL_RE = re.compile(r"https?://[^\s<>\"']+", re.I)
_TRACKING_PATH_RE = re.compile(r"/(?:track(?:ing)?|click|redirect|redir|outbound|links?)/", re.I)
_WRAPPER_QUERY_KEY_RE = re.compile(r"^(?:url|uri|target|destination|redirect|redirect_uri|next|return_to|continue)$", re.I)


def _r2_destination_domains(item: dict) -> list[str]:
    """Return a wrapper's embedded target host when it is locally encoded.

    No network requests are made. Tracking/redirect links are compared using
    an embedded destination when present; an opaque wrapper is not treated as
    proof of an organization mismatch.
    """
    raw = str(item.get("destination") or item.get("url") or "").strip()
    try:
        parsed = urlsplit(raw)
        host = (parsed.hostname or "").casefold().rstrip(".")
        _ = parsed.port
    except ValueError:
        return []
    if (parsed.scheme.casefold() not in {"http", "https"} or not host
            or not _valid_domain(host) or parsed.username is not None or parsed.password is not None):
        return []

    pieces = [parsed.path, parsed.query]
    query_pairs = parse_qsl(parsed.query, keep_blank_values=True, max_num_fields=100)
    wrapper = bool(_TRACKING_PATH_RE.search(parsed.path) or any(
        _WRAPPER_QUERY_KEY_RE.fullmatch(key.strip()) for key, _ in query_pairs
    ))
    for _, value in query_pairs:
        if not value:
            continue
        pieces.append(value)
        # Some tracking systems serialize the original destination in a
        # base64-url query payload. Decode only the local payload for parsing.
        if len(value) >= 16 and re.fullmatch(r"[A-Za-z0-9_=-]+", value):
            try:
                padded = value + "=" * (-len(value) % 4)
                decoded = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8", "ignore")
                if decoded and any(token in decoded.casefold() for token in ("http", "url", "destination")):
                    pieces.append(decoded.replace(r"\/", "/").replace("\\/", "/"))
                    wrapper = True
            except (ValueError, base64.binascii.Error):
                pass

    embedded_domains: list[str] = []
    for piece in pieces:
        candidate = str(piece or "")
        for _ in range(2):
            candidate = unquote(candidate).replace(r"\/", "/").replace("\\/", "/")
        for match in _URL_LITERAL_RE.finditer(candidate):
            try:
                embedded = (urlsplit(match.group(0).rstrip(".,);]}")).hostname or "")
            except ValueError:
                continue
            embedded = embedded.casefold().rstrip(".")
            if _valid_domain(embedded) and embedded != host:
                embedded_domains.append(embedded)
    if embedded_domains:
        return list(dict.fromkeys(embedded_domains))
    return [] if wrapper else [host]


def _credential_disclosure_evidence(text: str) -> str:
    """Return the matched request phrase, excluding quoted/educational content."""
    # The broad phrase matcher below is useful for locating a candidate span,
    # but action words such as "share" can also occur in protective or
    # informational wording. Only expose that span when the separate
    # affirmative-intent check confirms an actual request to the recipient.
    if not _has_affirmative_credential_disclosure_request(text):
        return ""
    for line in (text or "").splitlines():
        if line.lstrip().startswith(">"):
            continue
        for match in _CREDENTIAL_REQUEST_RE.finditer(line):
            prefix = line[max(0, match.start() - 85):match.start()]
            if _NEGATED_CREDENTIAL_REQUEST_RE.search(prefix):
                continue
            if _EDUCATIONAL_CREDENTIAL_CONTEXT_RE.search(prefix):
                continue
            return match.group(0).strip()[:120]
    return ""


def _has_credential_disclosure_request(text: str) -> bool:
    return bool(_credential_disclosure_evidence(text))


_POC3_R4_COMPLETED_EVENT_RE = re.compile(
    r"\b(?:password|passcode|recovery|account|security|two[- ]factor|two[- ]step|"
    r"verification|sign[- ]in|login)\s+(?:change|reset|update|recovery|verification|"
    r"request|settings?)\b[^.!?\n]{0,100}\b(?:completed|complete|successful|"
    r"successfully|confirmed|processed|updated|changed|enabled|disabled|finished)\b|"
    r"\b(?:the\s+)?(?:change|reset|recovery|verification)\s+you\s+"
    r"(?:initiated|requested|made)\b[^.!?\n]{0,100}\b"
    r"(?:completed|complete|successful|successfully|confirmed|processed)\b|"
    r"\b(?:requested\s+)?password\s+(?:change|reset)\s+"
    r"(?:completed|complete|successful|successfully|confirmed)\b",
    re.I,
)
_POC3_R4_PROTECTIVE_RE = re.compile(
    r"\b(?:(?:do\s+not|don't|never|will\s+never)\s+"
    r"(?:ask(?:\s+you)?\s+to\s+)?(?:share|send|disclose|reveal|tell|give|forward|reply|provide|enter|click)|"
    r"if\s+(?:this\s+)?wasn't\s+you|"
    r"if\s+you\s+did\s+not\s+(?:make|initiate|authorize)|"
    r"open\s+the\s+(?:official\s+)?app\s+directly|"
    r"use\s+the\s+(?:official\s+)?app\s+directly)\b",
    re.I,
)
_POC3_R4_DIRECT_REQUEST_RE = re.compile(
    r"\b(?:ask(?:s)?\s+(?:you|the\s+recipient)\s+to|"
    r"request(?:s)?\s+(?:you|the\s+recipient)\s+to|"
    r"require(?:s)?\s+(?:you|the\s+recipient)\s+to|"
    r"please\s+request\s+(?:your|the|a|an)\s+|"
    r"request\s+(?:your|the|a|an)\s+)"
    r"(?:share|send|provide|enter|input|type|confirm|submit|disclose|upload|"
    r"reply\s+with|email\s+us|tell\s+us|password|passcode|credentials|"
    r"login\s+details|bank\s+details|card\s+(?:number|details)|"
    r"identity\s+(?:details|document|information|number)|government\s+id|"
    r"one[- ]time\s+(?:password|code)|otp|pin|cvv)\b",
    re.I,
)


def _poc3_r4_segments(text: str) -> list[str]:
    primary = _r2_primary_content(str(text or ""))
    return [
        part.strip().rstrip(".!?;")
        for line in primary.splitlines()
        if not line.lstrip().startswith(">")
        for part in re.split(r"(?<=[.!?;])\s+", line)
        if part.strip()
    ]


_DELIVERED_CODE_ITEM_RE = re.compile(
    r"^(?:one[- ]time\s+(?:password|code)|otps?|verification\s+codes?|"
    r"sign[- ]in\s+codes?|login\s+codes?|authentication\s+codes?|passcodes?)$", re.I,
)

_DELIVERED_CODE_USAGE_ACTION_RE = re.compile(
    r"\b(?:enter|input|type|use|verify|confirm|submit|scan|copy)\b", re.I,
)

_CODE_DISCLOSURE_ACTION_RE = re.compile(
    r"\b(?:reply|send|share|provide|disclose|upload|email|tell|text|forward)\b", re.I,
)

_SENSITIVE_REQUEST_SCOPE_BREAK_RE = re.compile(
    r"\b(?:if|when|unless|although|though|but|however|instead|then|later|"
    r"previously|earlier|after|before|while|because|whereas|except)\b",
    re.I,
)

_POC3_R4_PRESSURE_ACTION_RE = re.compile(
    r"\b(?:please\s+)?(?:share|send|provide|enter|input|type|confirm|submit|disclose|upload|"
    r"reply\s+with|email\s+us|tell\s+us)\b", re.I,
)

_POC3_R4_ACCOUNT_CONSEQUENCE_RE = re.compile(
    r"\b(?:suspend(?:ed|ing|sion)?|suspens(?:ion|ions)|block(?:ed|ing)?|disable(?:d|ment)?|"
    r"close(?:d|ure)?|restrict(?:ed|ion)?|lock(?:ed|out)?|terminate(?:d)?|"
    r"deactivat(?:e|ed|ion)|delet(?:e|ed|ion)|lose|loss|remov(?:e|ed))\b", re.I,
)

_POC3_R4_ACTION_CONSEQUENCE_LINK_RE = re.compile(
    r"\b(?:unless|otherwise|else|if\s+(?:you|no\s+action|there\s+is\s+no)|"
    r"or\s+(?:(?:your|the)\s+)?(?:account|access|mailbox)|to\s+(?:avoid|prevent)|"
    # Account-continuity language explicitly links the requested action to the
    # threatened consequence (for example, "enter ... to keep it active").
    r"(?:to\s+)?(?:keep|maintain|retain)\s+(?:(?:your|the)\s+)?"
    r"(?:it|account|access|mailbox|profile)\s+(?:active|open|enabled|available)|"
    r"\bavoid\b[^.!?\n]{0,40}\b(?:suspend|block|disable|close|restrict|"
    r"lock|terminate|deactivat|delet|lose|loss)|failure\s+to\s+act|"
    r"without\s+(?:taking\s+)?action)\b", re.I,
)

def _sensitive_request_pairs(
    segment: str, *, include_auth_codes: bool = True,
) -> list[tuple[re.Match[str], re.Match[str]]]:
    """Pair request actions with their closest direct sensitive-data objects."""
    actions = list(_SENSITIVE_REQUEST_ACTION_RE.finditer(segment))
    item_by_span: dict[tuple[int, int], re.Match[str]] = {}
    patterns = (_ADDITIONAL_SENSITIVE_DATA_RE, INBOX_AUTH_CODE_TERM_RE) if include_auth_codes else (_ADDITIONAL_SENSITIVE_DATA_RE,)
    for pattern in patterns:
        for item in pattern.finditer(segment):
            item_by_span[(item.start(), item.end())] = item
    items = sorted(item_by_span.values(), key=lambda item: (item.start(), -item.end()))
    pairs: list[tuple[re.Match[str], re.Match[str]]] = []
    for action_index, action in enumerate(actions):
        following = [item for item in items if item.start() >= action.end()]
        if not following:
            continue
        item = following[0]
        between = segment[action.end():item.start()]
        if item.start() - action.end() > 90 or _SENSITIVE_REQUEST_SCOPE_BREAK_RE.search(between):
            continue
        if any(other.start() >= action.end() and other.end() <= item.start()
               for other in actions[action_index + 1:]):
            continue
        pairs.append((action, item))

        # Preserve coordinated lists ("name and date of birth") without
        # allowing an action to reach a separate later clause or request.
        prior_item = item
        for extra in following[1:]:
            connector = segment[prior_item.end():extra.start()]
            if extra.start() - prior_item.end() > 45:
                break
            if not re.fullmatch(
                r"\s*(?:(?:,\s*)?(?:and|or)\s+|,\s*)?"
                r"(?:(?:your|the|a|an|additional|personal|financial|identity)\s+)*",
                connector, re.I,
            ):
                break
            if any(other.start() >= prior_item.end() and other.end() <= extra.start()
                   for other in actions):
                break
            pairs.append((action, extra))
            prior_item = extra
    return pairs

def _poc3_r4_is_application_login_instruction(text: str) -> bool:
    """Recognize local app sign-in instructions without treating them as handoff."""
    segments = _poc3_r4_segments(str(text or ""))
    app_login = re.compile(
        r"\b(?:log|sign)\s+in\b[^.!?;\n]{0,100}\b(?:app|application)\b|"
        r"\b(?:app|application)\b[^.!?;\n]{0,100}\b(?:log|sign)\s+in\b", re.I,
    )
    entry = re.compile(r"\b(?:enter|input|type|confirm)\b", re.I)
    for index, segment in enumerate(segments):
        if not entry.search(segment) or not _CREDENTIAL_REQUEST_RE.search(segment):
            continue
        nearby = " ".join(segments[max(0, index - 4):min(len(segments), index + 2)])
        if app_login.search(nearby):
            return True
    return False

def _poc3_r4_request_pressure_related(text: str) -> bool:
    """Require a credential request tied locally to account consequence pressure."""
    segments = _poc3_r4_segments(str(text or ""))
    for index, segment in enumerate(segments):
        if not _credential_disclosure_evidence(segment):
            continue
        if _has_coercive_account_threat(segment):
            return True
        for start in (max(0, index - 1), index):
            window = " ".join(segments[start:min(len(segments), start + 2)])
            if (
                re.search(r"\b(?:account|mailbox|profile|access|sign[- ]?in|login)\b", window, re.I)
                and _POC3_R4_ACCOUNT_CONSEQUENCE_RE.search(window)
                and _POC3_R4_ACTION_CONSEQUENCE_LINK_RE.search(window)
                and _POC3_R4_PRESSURE_ACTION_RE.search(window)
            ):
                return True
    return False

def _poc3_r4_sensitive_item_count(text: str) -> int:
    """Count distinct sensitive-item concepts without case-only duplicates."""
    matches = re.findall(
        r"\b(?:otp|one[- ]time\s+(?:password|code)|pin|cvv|password|passcode|"
        r"recovery\s+code|credentials|login\s+details|card\s+(?:number|details)|bank\s+details)\b",
        str(text or ""), re.I,
    )
    return len({match.casefold() for match in matches})

def _poc3_r4_request_facts(text: str) -> tuple[bool, str | None, bool]:
    """Return affirmative request, its contextual phrase, and request/event conflict."""
    text = str(text or "")
    completed = bool(_POC3_R4_COMPLETED_EVENT_RE.search(text))
    ordinary_code_delivery = _is_ordinary_otp_delivery("", text)
    affirmative = False
    evidence = None
    for segment in _poc3_r4_segments(text):
        if (_NEGATED_SENSITIVE_REQUEST_RE.search(segment)
                or _EDUCATIONAL_CREDENTIAL_CONTEXT_RE.search(segment)):
            continue
        items = sorted(
            [*_ADDITIONAL_SENSITIVE_DATA_RE.finditer(segment), *INBOX_AUTH_CODE_TERM_RE.finditer(segment)],
            key=lambda match: (match.start(), match.end()),
        )
        for action, item in _sensitive_request_pairs(segment):
            if (ordinary_code_delivery
                    and _DELIVERED_CODE_ITEM_RE.fullmatch(item.group(0).strip())
                    and _DELIVERED_CODE_USAGE_ACTION_RE.search(action.group(0))
                    and not _CODE_DISCLOSURE_ACTION_RE.search(action.group(0))):
                continue
            affirmative = True
            evidence = segment[max(0, action.start()-25):min(len(segment), item.end()+20)].strip()
            break
        if not affirmative:
            direct = _POC3_R4_DIRECT_REQUEST_RE.search(segment)
            if direct and items:
                affirmative = True
                evidence = segment[max(0, direct.start()-15):min(len(segment), items[0].end()+20)].strip()
        if affirmative:
            break
    conflict = bool(affirmative and completed)
    return (False, evidence, True) if conflict else (affirmative, evidence, False)


def assess_request_meaning(context: dict) -> str:
    """Describe the message's request/event grammar without assigning a verdict."""
    if context.get("uncertain"):
        return "UNKNOWN"
    if context.get("request_detected"):
        return "AFFIRMATIVE_REQUEST"
    if context.get("completed_event"):
        return "COMPLETED_EVENT"
    if context.get("protective_guidance"):
        return "PROTECTIVE_GUIDANCE"
    if context.get("reason") == "SECURITY_NOTIFICATION":
        return "NOTIFICATION"
    return "NO_REQUEST_ESTABLISHED"


def assess_sensitive_information_context(
    *, subject: str = "", body: str = "", content_unavailable: bool = False,
    urls: list[dict] | None = None, authentication: dict | None = None,
    rule_ids: set[str] | None = None,
) -> dict:
    """Return R4 evidence states only; this helper never assigns an email verdict."""
    text = f"{subject or ''}\n{body or ''}"
    auth = authentication if isinstance(authentication, dict) else {}
    rules = {str(rule).upper() for rule in (rule_ids or set())}
    request, request_phrase, conflict = _poc3_r4_request_facts(text)
    auth_conflict = (
        any(str(auth.get(key, "unknown")).casefold() in {"fail", "softfail", "permerror", "temperror"}
            for key in ("spf", "dkim", "dmarc"))
        or str(auth.get("alignment", "unknown")).casefold() == "mismatch"
    )
    url_indicators = [
        str(indicator) for item in (urls or []) if isinstance(item, dict)
        for indicator in (item.get("indicators") or [])
    ]
    risky_url = any(
        _STRONG_DECEPTIVE_URL_RE.search(item)
        or re.search(r"shortening service|redirect-style parameter|deep subdomain|direct ip address|"
                     r"punycode|user-info before the hostname|displayed link text points to a different domain",
                     item, re.I)
        for item in url_indicators
    )
    independent = bool(
        rules.intersection({
            "POC3_R2", "POC3_R3", "POC3_R4", "POC3_R5",
            "POC3_FAKE_SECURITY_ALERT", "POC3_BRAND_IMPERSONATION",
            "POC3_OTP_HARVESTING", "POC3_CREDENTIAL_REQUEST_ACCOUNT_THREAT",
            "POC3_PRIZE_SCAM", "POC3_SUSPECTED_PRIZE_PHISHING",
            "POC3_PRIZE_IDENTITY_REVIEW", "POC3_FINANCIAL_DECEPTION",
        })
        or (request and auth_conflict)
        or (request and risky_url)
        or (request and _has_coercive_account_threat(text) and (auth_conflict or risky_url))
    )
    result = {
        "request_detected": False, "completed_event": False,
        "protective_guidance": False, "ordinary_security_notification": False,
        "uncertain": False, "independent_security_concern": independent, "reason": None,
    }
    if content_unavailable or (not subject.strip() and not body.strip()):
        result.update(uncertain=True, reason="CONTENT_UNAVAILABLE")
        result["request_meaning"] = assess_request_meaning(result)
        return result
    completed = bool(_POC3_R4_COMPLETED_EVENT_RE.search(text))
    protective = bool(_POC3_R4_PROTECTIVE_RE.search(text) or _has_protective_otp_warning(text))
    sensitive_mention = bool(_ADDITIONAL_SENSITIVE_DATA_RE.search(text))
    ordinary = _is_ordinary_otp_delivery(subject, body) or _is_authentication_verification_message(subject, body)
    result.update(completed_event=completed, protective_guidance=protective,
                  ordinary_security_notification=ordinary)
    if conflict:
        result.update(uncertain=True, reason="REQUEST_CONTEXT_CONFLICT")
    elif request:
        result.update(request_detected=True, reason="AFFIRMATIVE_SENSITIVE_REQUEST",
                      request_evidence=request_phrase)
    elif completed:
        result.update(reason="COMPLETED_SECURITY_EVENT")
    elif protective:
        result.update(reason="PROTECTIVE_SECURITY_GUIDANCE")
    elif ordinary:
        result.update(reason="SECURITY_NOTIFICATION")
    elif sensitive_mention:
        result.update(uncertain=True, reason="SENSITIVE_CONTEXT_UNCERTAIN")
    else:
        result.update(reason="NO_AFFIRMATIVE_REQUEST_ESTABLISHED")
    result["request_meaning"] = assess_request_meaning(result)
    return result


def evaluate_r4(context: dict, existing_r4_evidence: bool | dict) -> dict:
    """Describe R4 evidence status without applying a final classification."""
    confirmed = bool(existing_r4_evidence.get("confirmed")) if isinstance(existing_r4_evidence, dict) else bool(existing_r4_evidence)
    if confirmed:
        return {"rule_id": "POC3_R4", "status": "CONFIRMED_EVIDENCE"}
    if context.get("request_detected"):
        return {
            "status": "CORROBORATION_REQUIRED" if context.get("independent_security_concern")
            else "CONTEXTUAL_ASSESSMENT_REQUIRED",
            "request_detected": True,
        }
    if context.get("uncertain"):
        return {"status": "UNRESOLVED_CONTEXT"}
    return {"status": "NO_NEW_R4_EVIDENCE"}


def _has_affirmative_additional_sensitive_information_request(text: str) -> bool:
    """Detect recipient requests for sensitive information using contextual proximity."""
    ordinary_code_delivery = _is_ordinary_otp_delivery("", str(text or ""))
    for segment in _poc3_r4_segments(str(text or "")):
        if (_NEGATED_SENSITIVE_REQUEST_RE.search(segment)
                or _EDUCATIONAL_CREDENTIAL_CONTEXT_RE.search(segment)):
            continue
        for action, item in _sensitive_request_pairs(segment, include_auth_codes=False):
            delivered_code_use = bool(
                ordinary_code_delivery
                and _DELIVERED_CODE_ITEM_RE.fullmatch(item.group(0).strip())
                and _DELIVERED_CODE_USAGE_ACTION_RE.search(action.group(0))
                and not _CODE_DISCLOSURE_ACTION_RE.search(action.group(0))
            )
            if not delivered_code_use:
                return True
        items = list(_ADDITIONAL_SENSITIVE_DATA_RE.finditer(segment))
        for item in items:
            prefix_start = max(0, item.start() - 70)
            prefix = segment[prefix_start:item.start()]
            if (not _NEGATED_SENSITIVE_REQUEST_RE.search(prefix)
                    and re.search(r"\b(?:request|requests|ask|asks)\s+(?:your|the|a|an)\s*$", prefix, re.I)):
                return True
    return False


def _has_contextual_affirmative_sensitive_information_request(text: str) -> bool:
    result = assess_sensitive_information_context(body=str(text or ""))
    return bool(_has_affirmative_additional_sensitive_information_request(text) and not result["uncertain"])


_NEGATED_SENSITIVE_REQUEST_RE = re.compile(
    r"\b(?:never|do\s+not|don't|does\s+not|doesn't|will\s+not|won't|"
    r"cannot|can't)\b[^.!?;\n]{0,90}\b(?:ask|request|require|share|send|"
    r"provide|enter|input|type|confirm|submit|disclose|upload|reply)\b",
    re.I,
)


def _has_prize_linked_sensitive_information_request(text: str) -> bool:
    """Require an affirmative sensitive-data request near a prize claim/action."""
    segments = [
        part.strip() for part in re.split(r"(?<=[.!?])\s+|\r?\n+", text or "")
        if part.strip()
    ]
    for index in range(len(segments)):
        # Adjacent sentences/numbered steps allow natural claim flows while
        # keeping unrelated account text or footer requests out of scope.
        window = "\n".join(segments[max(0, index - 1):min(len(segments), index + 2)])
        if (
            _PRIZE_CLAIM_RE.search(window)
            and _PRIZE_ACTION_RE.search(window)
            and _has_affirmative_additional_sensitive_information_request(window)
        ):
            return True
    return False


def _has_prize_linked_advance_fee_request(text: str) -> bool:
    """Require the fee request and prize claim/action in the same sentence."""
    for segment in re.split(r"(?<=[.!?])\s+|\r?\n+", text or ""):
        if (
            _PRIZE_CLAIM_RE.search(segment)
            and _PRIZE_ACTION_RE.search(segment)
            and _PRIZE_FEE_RE.search(segment)
        ):
            return True
    return False


def _is_unexpected_prize_claim(text: str) -> bool:
    """Treat winner/selection language as unexpected absent prior-entry context."""
    return bool(
        _UNEXPECTED_PRIZE_CLAIM_RE.search(text or "")
        and not _PRIOR_PRIZE_PARTICIPATION_RE.search(text or "")
    )


def _prize_associated_action_links(
    urls: list[dict], text: str,
) -> list[dict]:
    """Return clickable links locally associated with a prize claim action."""
    folded = (text or "").casefold()
    associated = []
    for item in urls or []:
        if not item.get("clickable"):
            continue
        label = str(item.get("display_text") or "").strip()
        destination = str(item.get("destination") or item.get("url") or "").strip()
        if not label or not destination or _NON_ACTION_LINK_LABEL_RE.search(label):
            continue
        # Anchor text is visible in the combined subject/body text. Use a
        # bounded neighborhood so an unrelated footer link cannot borrow an
        # earlier prize claim from elsewhere in the message.
        position = folded.find(label.casefold())
        if position < 0:
            continue
        window = (text or "")[max(0, position - 180):position + len(label) + 180]
        try:
            path = urlsplit(destination).path
        except ValueError:
            path = ""
        link_context = f"{label} {path}"
        link_is_prize_related = bool(
            _PRIZE_LINK_CONTEXT_RE.search(link_context)
        )
        if (
            link_is_prize_related
            and _PRIZE_CLAIM_RE.search(window)
            and _PRIZE_ACTION_RE.search(window)
        ):
            associated.append(item)
    return associated


def _is_direct_credential_handoff(text: str) -> bool:
    if not _has_affirmative_credential_disclosure_request(text):
        return False
    evidence = _credential_disclosure_evidence(text)
    return bool(evidence and _CREDENTIAL_HANDOFF_RE.search(evidence))


def _has_affirmative_otp_disclosure_request(text: str) -> bool:
    """Detect a non-negated request to disclose an OTP or verification code."""
    for line in (text or "").splitlines():
        if line.lstrip().startswith(">"):
            continue
        for match in _CREDENTIAL_REQUEST_RE.finditer(line):
            if not INBOX_AUTH_CODE_TERM_RE.search(match.group(0)):
                continue
            prefix = line[max(0, match.start() - 85):match.start()]
            if (_NEGATED_CREDENTIAL_REQUEST_RE.search(prefix)
                    or _EDUCATIONAL_CREDENTIAL_CONTEXT_RE.search(prefix)):
                continue
            return True
    return False


def _has_otp_disclosure_by_reply(text: str) -> bool:
    """Require the affirmative OTP request itself to name a reply/contact route."""
    reply_route = re.compile(
        r"\b(?:reply\s+with|respond\s+with|email\s+us|text\s+us|"
        r"send\s+(?:us\s+|it\s+to\s+us|your\s+)(?:your\s+)?|"
        r"share\s+(?:it\s+)?with\s+us|by\s+reply(?:ing)?)\b", re.I,
    )
    for line in (text or "").splitlines():
        if line.lstrip().startswith(">"):
            continue
        for match in _CREDENTIAL_REQUEST_RE.finditer(line):
            if not INBOX_AUTH_CODE_TERM_RE.search(match.group(0)):
                continue
            prefix = line[max(0, match.start() - 85):match.start()]
            if (_NEGATED_CREDENTIAL_REQUEST_RE.search(prefix)
                    or _EDUCATIONAL_CREDENTIAL_CONTEXT_RE.search(prefix)):
                continue
            if reply_route.search(match.group(0)):
                return True
    return False


def _has_protective_otp_warning(text: str) -> bool:
    """Recognize an OTP safety warning, including 'never share it' wording."""
    warning_action = re.compile(
        r"\b(?:do\s+not|don't|never|will\s+never\s+ask(?:\s+you)?\s+to)\b"
        r"[^.!?\n]{0,65}\b(?:share|disclose|reveal|tell|give|forward)\b",
        re.I,
    )
    for line in (text or "").splitlines():
        if (INBOX_AUTH_CODE_TERM_RE.search(line)
                and warning_action.search(line)):
            return True
    return False


def _has_legacy_coercive_account_threat(text: str) -> bool:
    """Preserve the pre-candidate coercion predicate as a compatibility path."""
    coercive_pressure = re.compile(
        r"\b(?:suspend(?:ed|ing)?|suspens(?:ion|ions)|block(?:ed)?|disable(?:d)?|"
        r"close(?:d)?|restrict(?:ed|ion)?|terminate(?:d)?|immediately|"
        r"within\s+\d+\s+hours|failure\s+to\s+act|urgent)\b", re.I,
    )
    return bool(_ACCOUNT_SECURITY_THREAT_RE.search(text or "")
                and coercive_pressure.search(text or ""))


class _CoercionVisibleTextParser(HTMLParser):
    """Extract human-visible text for coercion checks, excluding hidden markup."""

    _SUPPRESSED_TAGS = {"head", "script", "style", "title", "noscript", "template"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._stack: list[tuple[str, bool]] = []
        self._suppressed_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {str(name).casefold(): str(value or "") for name, value in attrs}
        style = values.get("style", "")
        suppress = bool(
            tag.casefold() in self._SUPPRESSED_TAGS
            or "hidden" in values
            or values.get("aria-hidden", "").casefold() == "true"
            or re.search(r"(?:display\s*:\s*none|visibility\s*:\s*hidden|mso-hide\s*:\s*all)", style, re.I)
        )
        self._stack.append((tag.casefold(), suppress))
        if suppress:
            self._suppressed_depth += 1

    def handle_endtag(self, tag: str) -> None:
        wanted = tag.casefold()
        for index in range(len(self._stack) - 1, -1, -1):
            if self._stack[index][0] == wanted:
                removed = self._stack[index:]
                self._stack = self._stack[:index]
                self._suppressed_depth = max(
                    0, self._suppressed_depth - sum(1 for _, suppressed in removed if suppressed)
                )
                break

    def handle_data(self, data: str) -> None:
        if not self._suppressed_depth and data.strip():
            self.parts.append(data.strip())

def _coercion_visible_text(value: str) -> str:
    """Return visible text, so CSS/hidden markup cannot supply threat words."""
    source = html.unescape(str(value or ""))
    if not re.search(
        r"</?(?:html|body|head|style|script|table|tr|td|div|p|span|a|section|article|template)\b",
        source,
        re.I,
    ):
        return re.sub(r"\s+", " ", source).strip()
    parser = _CoercionVisibleTextParser()
    try:
        parser.feed(source)
    except Exception:
        return ""
    return re.sub(r"\s+", " ", " ".join(parser.parts)).strip()

def _has_coercive_account_threat(text: str) -> bool:
    """Recognize account consequences linked to coercive pressure or action."""
    content = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", _r2_primary_content(str(text or "")))
    account = re.compile(r"\b(?:account|mailbox|profile|access|sign[- ]?in|login|service access)\b", re.I)
    consequence = re.compile(
        r"\b(?:suspend(?:ed|ing|sion)?|block(?:ed|ing)?|disable(?:d|ment)?|"
        r"close(?:d|ure)?|restrict(?:ed|ion)?|lock(?:ed|out)?|terminate(?:d|ion)?|"
        r"deactivat(?:e|ed|ion)|delet(?:e|ed|ion))\b", re.I,
    )
    pressure = re.compile(
        r"\b(?:unless|otherwise|failure\s+to\s+act|immediately|urgent|"
        r"within\s+\d+\s+hours|will\s+(?:(?:be\s+)?(?:closed|locked|blocked|"
        r"suspended|disabled|restricted|terminated|deactivated|deleted)|"
        r"(?:close|lock|block|suspend|disable|restrict|terminate|deactivate|delete)))\b", re.I,
    )
    for match in account.finditer(content):
        window = content[max(0, match.start() - 60):match.end() + 145]
        if consequence.search(window) and pressure.search(window):
            return True
    return bool(
        _has_legacy_coercive_account_threat(content)
        or (_ACCOUNT_SECURITY_THREAT_RE.search(content) and pressure.search(content))
    )


_ACCOUNT_CONSEQUENCE_RE = re.compile(
    r"\b(?:suspend(?:ed|ing|sion)?|block(?:ed|ing)?|disable(?:d|ment)?|"
    r"close(?:d|ure)?|restrict(?:ed|ion)?|lock(?:ed|out)?|terminate(?:d)?|"
    r"deactivat(?:e|ed|ion)|delet(?:e|ed|ion)|lose|loss|remov(?:e|ed))\b",
    re.I,
)
_ACCOUNT_ACTION_CONSEQUENCE_LINK_RE = re.compile(
    r"\b(?:unless|otherwise|else|if\s+(?:you|no\s+action|there\s+is\s+no)|"
    r"or\s+(?:(?:your|the)\s+)?(?:account|access|mailbox)|to\s+avoid|"
    r"\bavoid\b[^.!?\n]{0,40}\b(?:suspend|block|disable|close|restrict|"
    r"lock|terminate|deactivat|delet|lose|loss)|failure\s+to\s+act|"
    r"without\s+(?:taking\s+)?action)\b",
    re.I,
)


def _has_coercive_account_consequence_tied_to_action(text: str) -> bool:
    """Require an account consequence and recipient-directed action in nearby text."""
    content = _r2_primary_content(_coercion_visible_text(text or ""))
    # Corpus messages sometimes concatenate sentence starts without a space.
    content = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", content)
    segments = [
        part.strip() for part in re.split(r"(?<=[.!?])\s+|\r?\n+", content)
        if part.strip()
    ]
    for index in range(len(segments)):
        # Adjacent clauses cover common "act or the account will be blocked"
        # wording while keeping unrelated footer or account references apart.
        window = " ".join(segments[index:index + 2])
        if not (
            _ACCOUNT_SECURITY_THREAT_RE.search(window)
            and _has_coercive_account_threat(window)
            and _ACCOUNT_CONSEQUENCE_RE.search(window)
            and _has_recipient_directed_security_action(window)
        ):
            continue
        if (_PROTECTIVE_TRANSACTION_GUIDANCE_RE.search(window)
                or _SECURITY_AWARENESS_EXAMPLE_RE.search(window)
                or _EDUCATIONAL_CREDENTIAL_CONTEXT_RE.search(window)):
            continue
        # Require explicit conditional/consequence language even when both
        # elements share a sentence, so incidental co-occurrence is not enough.
        if _ACCOUNT_ACTION_CONSEQUENCE_LINK_RE.search(window):
            return True
    return False

_REVIEW_ACCOUNT_CONTEXT_RE = re.compile(
    r"\b(?:account|mailbox|e-mail|email|mail|profile|login|log\s?in|"
    r"sign\s?in|online access|service access|user access)\b", re.I,
)
_REVIEW_RECIPIENT_ACCOUNT_ACTION_RE = re.compile(
    r"\b(?:verify|confirm|update|restore|reactivate|unlock|sign\s?in|"
    r"log\s?in|review|complete|validate|enter|provide|submit|renew|"
    r"change|secure|upgrade|click|visit|reply|call|contact|scan)\b", re.I,
)
_REVIEW_CONDITIONAL_CONSEQUENCE_RE = re.compile(
    r"\b(?:unless|otherwise|or\s+(?:your|the)\s+(?:account|access|mailbox)|"
    r"to\s+avoid|failure\s+to\b|"
    r"if\s+(?:you\s+)?(?:do\s+not|don't|fail|ignore)|"
    r"if\s+(?:a\s+)?(?:verification|response|action|request)[^.!?\n]{0,50}"
    r"\b(?:not\s+(?:received|gotten|completed|provided)|failure)\b|"
    r"if\s+not\s+(?:completed|updated|verified)|"
    r"will\s+be\s+(?:suspended|blocked|disabled|restricted|locked|"
    r"deleted|terminated|deactivated)|"
    r"(?:suspend|block|disable|restrict|lock|delete|terminate|deactivate)[^.!?\n]{0,45}"
    r"\b(?:unless|otherwise|if\s+not|failure\s+to)\b)", re.I,
)
_REVIEW_ACCOUNT_THREAT_RE = re.compile(
    r"\b(?:suspend(?:ed|sion)?|block(?:ed)?|disable(?:d)?|clos(?:e|ed|ure)|"
    r"restrict(?:ed|ion)?|lock(?:ed|out)?|terminat(?:e|ed|ion)|"
    r"deactivat(?:e|ed|ion)|delet(?:e|ed|ion)|lose\s+access|data\s+loss|"
    r"expir(?:e|es|ed)|shut\s?down|unable\s+to\s+(?:send|receive|access))\b", re.I,
)
_PROTECTIVE_TRANSACTION_GUIDANCE_RE = re.compile(
    r"\b(?:if\s+(?:this\s+)?(?:wasn't|was\s+not|isn't|is\s+not)\s+you|"
    r"if\s+you\s+do\s+not\s+recognize\s+(?:this|the)\s+(?:transaction|payment|activity)|"
    r"if\s+(?:you\s+)?did\s+not\s+(?:make|authorize|recognize)|"
    r"if\s+not\s+(?:done|initiated|authorized)\s+by\s+you|"
    r"to\s+report\s+(?:this\s+)?(?:transaction|fraud|activity)|"
    r"report\s+(?:this\s+)?(?:transaction|fraud|activity)|"
    r"(?:call|contact)\b[^.!?\n]{0,65}\b(?:bank|card\s+issuer|support)|"
    r"block\s+(?:your\s+)?(?:card|payment\s+card)|"
    r"stop\s+(?:any\s+)?further\s+(?:debits?|transactions?))\b", re.I,
)
_SECURITY_AWARENESS_EXAMPLE_RE = re.compile(
    r"\b(?:security\s+awareness|phishing\s+(?:awareness|training|simulation)|"
    r"security\s+training|training\s+(?:example|exercise)|"
    r"attackers?\s+(?:may|might|often|sometimes)\s+(?:claim|say|ask|request))\b",
    re.I,
)


def _has_contextual_coercive_account_action(text: str) -> bool:
    """Find an account action tied to a stated loss/restriction consequence.

    This is a Review-only signal, gated by an existing POC3 ML phishing
    prediction. It complements the stricter legacy helper for alternate
    grammatical forms; it does not add confirmed-phishing evidence. Protective
    transaction-reporting instructions and educational examples are excluded.
    """
    content = _r2_primary_content(_coercion_visible_text(text or ""))
    content = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", content)
    segments = [
        part.strip() for part in re.split(r"(?<=[.!?])\s+|\r?\n+", content)
        if part.strip() and not part.lstrip().startswith(">")
    ]
    for index in range(len(segments)):
        window = " ".join(segments[index:index + 2])
        if not (
            _REVIEW_ACCOUNT_CONTEXT_RE.search(window)
            and _REVIEW_ACCOUNT_THREAT_RE.search(window)
            and _REVIEW_RECIPIENT_ACCOUNT_ACTION_RE.search(window)
            and _REVIEW_CONDITIONAL_CONSEQUENCE_RE.search(window)
        ):
            continue
        if (_PROTECTIVE_TRANSACTION_GUIDANCE_RE.search(window)
                or _SECURITY_AWARENESS_EXAMPLE_RE.search(window)
                or _EDUCATIONAL_CREDENTIAL_CONTEXT_RE.search(window)):
            continue
        if _has_coercive_account_consequence_tied_to_action(window):
            return True
    return False

def _has_untrusted_action_destination(urls: list[dict]) -> bool:
    """Treat concrete deceptive/risky URL indicators as untrusted; ignore long queries alone."""
    suspicious = re.compile(
        r"destination could not be parsed or verified|does not use https|shortening service|"
        r"redirect-style parameter|deep subdomain|direct ip address|punycode|"
        r"user-info before the hostname|displayed link text points to a different domain",
        re.I,
    )
    for item in urls or []:
        if not isinstance(item, dict):
            continue
        indicators = item.get("indicators") if isinstance(item.get("indicators"), list) else []
        if any(suspicious.search(str(indicator)) for indicator in indicators):
            return True
        if str(item.get("reputation") or "").casefold() in {"malicious", "phishing"}:
            return True
    return False


def _otp_phishing_evidence(text: str, urls: list[dict]) -> bool:
    """Confirm an OTP-harvesting pattern only with a disclosure route and added corroboration."""
    has_otp = bool(INBOX_AUTH_CODE_TERM_RE.search(text or ""))
    warns_not_to_share_otp = _has_protective_otp_warning(text or "")
    requests_otp_disclosure = _has_affirmative_otp_disclosure_request(text or "")
    if warns_not_to_share_otp and not requests_otp_disclosure:
        return False
    requests_otp_by_reply = _has_otp_disclosure_by_reply(text or "")
    requests_otp_through_untrusted_destination = bool(
        requests_otp_disclosure and _has_untrusted_action_destination(urls)
    )
    has_credential_harvesting_evidence = _has_affirmative_credential_disclosure_request(text or "")
    has_coercive_account_threat = _has_coercive_account_threat(text or "")
    return bool(
        has_otp
        and requests_otp_disclosure
        and (requests_otp_by_reply or requests_otp_through_untrusted_destination)
        and (has_credential_harvesting_evidence or has_coercive_account_threat)
    )


def _valid_list_unsubscribe(headers: dict) -> bool:
    """Accept only syntactically valid mailto or HTTPS unsubscribe URIs."""
    raw_values = [value for name, value in (headers or {}).items()
                  if str(name).casefold().replace("_", "-") == "list-unsubscribe"]
    for raw in raw_values:
        for uri in re.findall(r"<([^<>]+)>", str(raw)):
            uri = uri.strip()
            if uri.casefold().startswith("mailto:"):
                address = uri[7:].split("?", 1)[0]
                parsed_address = parseaddr(address)[1]
                if (parsed_address == address and re.fullmatch(
                        r"[^@\s<>]+@[^@\s<>]+\.[A-Za-z]{2,}", address)
                        and _valid_domain(address.rsplit("@", 1)[1])):
                    return True
            elif uri.casefold().startswith("https://"):
                try:
                    parsed = urlsplit(uri)
                    host = (parsed.hostname or "").casefold().rstrip(".")
                    if parsed.username is None and parsed.password is None and _valid_domain(host):
                        return True
                except ValueError:
                    continue
    return False


def _strict_authentication_alignment(headers: dict, sender_domain: str) -> bool:
    """Require aligned SPF, DKIM, and DMARC domains in Authentication-Results."""
    values = [str(value) for name, value in (headers or {}).items()
              if str(name).casefold().replace("_", "-") == "authentication-results"]
    segments = [segment.casefold() for value in values for segment in value.split(";")]
    required = {
        "spf": "smtp.mailfrom",
        "dkim": "header.d",
        "dmarc": "header.from",
    }
    organization = _organization_domain(sender_domain)
    if not organization:
        return False
    for method, domain_key in required.items():
        candidates = []
        for segment in segments:
            if re.search(rf"\b{method}\s*=\s*pass\b", segment):
                candidates.extend(re.findall(rf"\b{re.escape(domain_key)}\s*=\s*([a-z0-9.-]+)", segment))
        if not candidates or not any(_same_organization(domain, organization) for domain in candidates):
            return False
    return True


def _dmarc_header_from_aligned(headers: dict, sender_domain: str) -> bool:
    """Require a passing DMARC result whose header.from aligns to the sender."""
    organization = _organization_domain(sender_domain)
    if not organization:
        return False
    values = [str(value) for name, value in (headers or {}).items()
              if str(name).casefold().replace("_", "-") == "authentication-results"]
    for value in values:
        for segment in value.casefold().split(";"):
            if not re.search(r"\bdmarc\s*=\s*pass\b", segment):
                continue
            domains = re.findall(r"\bheader\.from\s*=\s*([a-z0-9.-]+)", segment)
            if any(_same_organization(domain, organization) for domain in domains):
                return True
    return False


def _sender_role_signal(sender_address: str, authentication: dict, headers: dict,
                        sender_domain: str) -> dict[str, object]:
    """Return an auditable role hint from the parsed address and auth evidence.

    Only an exact, case-insensitive local-part match is recognized. This
    signal describes sender function; it does not establish message purpose.
    """
    parsed_address = parseaddr(str(sender_address or ""))[1]
    role = "unknown"
    role_token = None
    address_domain = ""
    if (parsed_address.count("@") == 1 and not any(ch.isspace() for ch in parsed_address)
            and re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+", parsed_address)):
        local_part, address_domain = parsed_address.rsplit("@", 1)
        if local_part and _valid_domain(address_domain):
            recognized_token = local_part.casefold()
            if recognized_token in SENDER_ROLE_LOCAL_PARTS:
                role_token = recognized_token
                role = SENDER_ROLE_LOCAL_PARTS[recognized_token]

    auth = authentication if isinstance(authentication, dict) else {}
    explicitly_authenticated = bool(
        role != "unknown"
        and address_domain.casefold().rstrip(".") == str(sender_domain or "").casefold().rstrip(".")
        and all(str(auth.get(method) or "unknown").casefold() == "pass"
                for method in ("spf", "dkim", "dmarc"))
        and str(auth.get("alignment") or "unknown").casefold() == "aligned"
        and _dmarc_header_from_aligned(headers or {}, sender_domain)
        and _all_passing_dmarc_header_from_domains_align(headers or {}, sender_domain)
        and not _has_explicit_authentication_failure(headers or {})
    )
    return {
        "role": role,
        "role_token": role_token,
        "authentication_status": "verified_aligned" if explicitly_authenticated else "unknown_or_unverified",
        "authenticated_aligned": explicitly_authenticated,
        "purpose_corroborated": False,
        "routing_eligible": False,
    }


def _all_passing_dmarc_header_from_domains_align(headers: dict, sender_domain: str) -> bool:
    """Reject conflicting passing DMARC header.from values for a narrow exception."""
    organization = _organization_domain(sender_domain)
    if not organization:
        return False
    saw_passing_header_from = False
    for name, value in (headers or {}).items():
        if str(name).casefold().replace("_", "-") != "authentication-results":
            continue
        for segment in str(value).casefold().split(";"):
            if not re.search(r"\bdmarc\s*=\s*pass\b", segment):
                continue
            domains = re.findall(r"\bheader\.from\s*=\s*([a-z0-9.-]+)", segment)
            if not domains or any(not _same_organization(domain, organization) for domain in domains):
                return False
            saw_passing_header_from = True
    return saw_passing_header_from


def _has_explicit_authentication_failure(headers: dict) -> bool:
    """Detect any explicit SPF/DKIM/DMARC failure in supplied auth headers."""
    failure = re.compile(
        r"\b(?:spf|dkim|dmarc)\s*=\s*(?:fail|softfail|permerror|temperror|policy)\b",
        re.I,
    )
    return any(
        failure.search(str(value))
        for name, value in (headers or {}).items()
        if str(name).casefold().replace("_", "-") in {
            "authentication-results", "arc-authentication-results", "received-spf",
        }
    )


def _is_verified_esp_tracking_destination(destination: str) -> bool:
    """Recognize only a documented ESP tracking host/path signature."""
    try:
        parsed = urlsplit(str(destination or ""))
        host = (parsed.hostname or "").casefold().rstrip(".")
        port = parsed.port
    except ValueError:
        return False
    path_prefixes = _VERIFIED_ESP_TRACKING_HOST_PATHS.get(host)
    return bool(
        parsed.scheme.casefold() == "https"
        and parsed.username is None
        and parsed.password is None
        and port in (None, 443)
        and path_prefixes
        and any(parsed.path.startswith(prefix) and len(parsed.path) > len(prefix)
                for prefix in path_prefixes)
    )


def _strict_dkim_alignment(headers: dict, sender_domain: str) -> bool:
    """Accept DKIM for Rule 5 only from aligned Authentication-Results evidence."""
    values = [str(value) for name, value in (headers or {}).items()
              if str(name).casefold().replace("_", "-") == "authentication-results"]
    organization = _organization_domain(sender_domain)
    if not organization:
        return False
    for segment in (part.casefold() for value in values for part in value.split(";")):
        if not re.search(r"\bdkim\s*=\s*pass\b", segment):
            continue
        domains = re.findall(r"\bheader\.d\s*=\s*([a-z0-9.-]+)", segment)
        if any(_same_organization(domain, organization) for domain in domains):
            return True
    return False


def _r2_primary_content(text: str) -> str:
    """Exclude recognizable footer/disclaimer text from R2/R3 context."""
    value = str(text or "")
    footer = _R2_FOOTER_START_RE.search(value)
    return value[:footer.start()] if footer else value


def _has_recipient_directed_security_action(text: str) -> bool:
    """Require an action request to be directed at the recipient."""
    value = _r2_primary_content(text)
    return bool(_ACTION_REQUEST_RE.search(value) and _R2_DIRECTION_RE.search(value))


def _r2_action_reference_ids(text: str) -> set[str]:
    """Return numbered references explicitly attached to a directed action."""
    content = _r2_primary_content(text)
    references: set[str] = set()
    for match in _R2_REFERENCE_RE.finditer(content):
        # A sentence-sized neighborhood ties the marker to its action without
        # borrowing unrelated requests elsewhere in the message.
        start = max(content.rfind(mark, 0, match.start()) for mark in (".", "!", "?", "\n"))
        ends = [content.find(mark, match.end()) for mark in (".", "!", "?", "\n")]
        ends = [end for end in ends if end >= 0]
        end = min(ends) if ends else len(content)
        sentence = content[start + 1: end]
        if _ACTION_REQUEST_RE.search(sentence) and _R2_DIRECTION_RE.search(sentence):
            references.add(match.group(1))
    return references


def _r2_link_action_context(item: dict, text: str) -> bool:
    """Check that a valid link is locally associated with a recipient action."""
    destination = str(item.get("destination") or item.get("url") or "").strip()
    try:
        parsed = urlsplit(destination)
        host = (parsed.hostname or "").casefold().rstrip(".")
        # Accessing port validates malformed port syntax as well.
        _ = parsed.port
    except ValueError:
        return False
    if (parsed.scheme.casefold() not in {"http", "https"}
            or not host or not _valid_domain(host)
            or parsed.username is not None or parsed.password is not None):
        return False
    supplied_domain = str(item.get("domain") or "").casefold().rstrip(".")
    if supplied_domain and supplied_domain != host:
        return False

    label = str(item.get("display_text") or "").strip()
    if label and _NON_ACTION_LINK_LABEL_RE.search(label):
        return False
    content = _r2_primary_content(text)
    candidates = [label] if label else []
    # Plain-text URLs can still be evaluated, but only at their visible
    # position; hidden/invalid destinations cannot borrow unrelated wording.
    candidates.extend((destination, host))
    positions = []
    for candidate in candidates:
        if not candidate:
            continue
        positions.extend(match.start() for match in re.finditer(re.escape(candidate), content, re.I))
    if not positions:
        # Some plain-text messages put numbered destinations in a link list
        # after boilerplate. Accept only a reference explicitly attached to a
        # recipient-directed action in the primary message text.
        reference_ids = _r2_action_reference_ids(text)
        if not reference_ids:
            return False
        footer = _R2_FOOTER_START_RE.search(str(text or ""))
        if not footer:
            return False
        footer_text = str(text or "")[footer.start():]
        return any(
            re.search(rf"\[{re.escape(reference_id)}\]\s*<?{re.escape(destination)}", footer_text, re.I)
            for reference_id in reference_ids
        )
    for position in positions:
        end = position + max(1, len(label or destination))
        window = content[max(0, position - 150):min(len(content), end + 150)]
        # Footer language adjacent to the link is excluded even if the text
        # before the footer contains a separate action request.
        if _R2_FOOTER_START_RE.search(window):
            continue
        if _ACTION_REQUEST_RE.search(window) and _R2_DIRECTION_RE.search(window):
            return True
    return False


def _r2_security_sensitive_action_context(item: dict, text: str) -> bool:
    """Require the specific link and a security-sensitive account action in one clause.

    A third-party tracker or destination is common in ordinary campaigns. A
    domain difference is therefore an R2 clue only when the same recipient-
    directed clause asks for a security-sensitive account or credential action.
    This does not authenticate or trust a redirect destination.
    """
    if not _r2_link_action_context(item, text):
        return False
    content = _r2_primary_content(str(text or ""))
    destination = str(item.get("destination") or item.get("url") or "").strip()
    try:
        host = (urlsplit(destination).hostname or "").casefold().rstrip(".")
    except ValueError:
        host = ""
    link_tokens = [str(item.get("display_text") or "").strip(), destination, host]
    link_tokens = [token.casefold() for token in link_tokens if token]
    # Split only at punctuation followed by whitespace so periods inside URL
    # host names are not mistaken for sentence boundaries.
    for clause in re.split(r"(?<=[.!?])\s+|\r?\n+", content):
        clause_folded = clause.casefold()
        linked_here = any(token in clause_folded for token in link_tokens)
        if (linked_here
                and _R2_SECURITY_SENSITIVE_ACTION_RE.search(clause)
                and _R2_DIRECTION_RE.search(clause)):
            return True
    return False



def _poc3_evidence_rules(*, subject: str, body: str, sender: str, sender_domain: str,
                         urls: list[dict], auth: dict, headers: dict,
                         strict_auth_aligned: bool | None = None,
                         all_destinations_align: bool | None = None,
                         display_name: str = "") -> list[dict[str, str]]:
    """Apply conservative POC3 risk indicators; rules never assert legitimacy."""
    text = f"{subject or ''}\n{body or ''}"
    organization = _organization_domain(sender_domain)
    rules: list[dict[str, str]] = []

    # R1 requires all three mechanisms and every extracted destination to align.
    clickable_urls = [item for item in urls if item.get("clickable")]
    destination_domains = [str(item.get("domain") or "") for item in clickable_urls]
    if all_destinations_align is None:
        all_destinations_align = bool(destination_domains) and all(
            _same_organization(domain, organization) for domain in destination_domains
        )
    if strict_auth_aligned is None:
        strict_auth_aligned = _strict_authentication_alignment(headers, sender_domain)
    if (all(auth.get(method) == "pass" for method in ("spf", "dkim", "dmarc"))
            and strict_auth_aligned and all_destinations_align):
        rules.append({"id": "POC3_R1", "reason":
                      "SPF, DKIM, and DMARC pass and the supplied link domains align with the sender organization; this lowers risk but does not prove safety."})

    action_request = _has_recipient_directed_security_action(text)
    if action_request and organization:
        action_link_domains = [
            domain for item in urls
            if isinstance(item, dict) and _r2_security_sensitive_action_context(item, text)
            for domain in _r2_destination_domains(item)
        ]
        mismatches = sorted({domain for domain in action_link_domains
                             if _valid_domain(domain) and not _same_organization(domain, organization)})
        if mismatches:
            rules.append({"id": "POC3_R2", "reason":
                          "Recipient-directed action link domain(s) " + ", ".join(mismatches[:3])
                          + f" differ from sender organization {organization}; destination links were not followed."})

    # A third-party action link is not itself proof of phishing. Promote the
    # mismatch only when the sender authentication also contradicts the
    # claimed institutional context (DMARC/alignment failure or multiple
    # independent authentication failures).
    auth_failures = sum(auth.get(method) in {"fail", "softfail", "permerror"}
                        for method in ("spf", "dkim", "dmarc"))
    auth_identity_conflict = (
        auth.get("alignment") == "mismatch"
        or auth.get("dmarc") in {"fail", "softfail", "permerror"}
        or auth_failures >= 2
    )
    if (any(rule["id"] == "POC3_R2" for rule in rules)
            and auth_identity_conflict
            and _INSTITUTIONAL_CONTEXT_RE.search(text)
            and _ACTION_REQUEST_RE.search(text)):
        rules.append({"id": "POC3_R5", "reason":
                      "An institutional action link is inconsistent with the sender domain and the supplied authentication evidence also conflicts with the visible sender identity."})

    sender_address = parseaddr(sender or "")[1]
    sender_domain_from_address = sender_address.rsplit("@", 1)[1].casefold().rstrip(".") if "@" in sender_address else ""
    # Address-local-part shapes and display-name matches are not identity
    # evidence. Keep R3 limited to a known public-webmail sender plus a
    # recipient-directed institutional action request.
    public_webmail_sender = sender_domain_from_address in _FREE_WEBMAIL_DOMAINS
    r3_content = _r2_primary_content(f"{subject or ''} {text}")
    institutional_context = bool(_INSTITUTIONAL_CONTEXT_RE.search(r3_content))
    if (public_webmail_sender and institutional_context
            and _has_recipient_directed_security_action(r3_content)):
        rules.append({"id": "POC3_R3", "reason":
                      "A public-webmail sender makes a recipient-directed institutional action request; sender identity is unverified."})

    credential_evidence = _credential_disclosure_evidence(text)
    credential_handoff = _is_direct_credential_handoff(text)
    otp_disclosure_request = _has_affirmative_otp_disclosure_request(text)
    otp_phishing = _otp_phishing_evidence(text, urls)
    otp_request_without_additional_sensitive_data = bool(
        otp_disclosure_request
        and not _has_affirmative_additional_sensitive_information_request(text)
    )
    url_indicators = [
        str(indicator)
        for item in urls if isinstance(item, dict)
        for indicator in (item.get("indicators") or [])
    ]
    strong_deceptive_url = any(_STRONG_DECEPTIVE_URL_RE.search(item) for item in url_indicators)
    suspicious_destination = any(re.search(
        r"url does not use https|shortening service|redirect-style parameter|deep subdomain|direct ip address|"
        r"punycode hostname|user-info before the hostname|displayed link text points to a different domain",
        indicator, re.I,
    ) for indicator in url_indicators)
    auth_failure = any(auth.get(method) in {"fail", "softfail", "permerror", "temperror"}
                       for method in ("spf", "dkim", "dmarc"))
    auth_conflict = auth_failure or auth.get("alignment") == "mismatch"
    coercive_request_context = _poc3_r4_request_pressure_related(text)
    application_login_instruction = _poc3_r4_is_application_login_instruction(text)
    contextual_credential_evidence = bool(
        credential_evidence
        and (not application_login_instruction or coercive_request_context)
    )
    has_action_destination = any(
        isinstance(item, dict)
        and bool(str(item.get("destination") or item.get("url") or "").strip())
        for item in urls
    )
    has_coercive_account_threat = coercive_request_context
    if (
        credential_evidence
        and has_action_destination
        and has_coercive_account_threat
        and not otp_request_without_additional_sensitive_data
    ):
        rules.append({"id": "POC3_CREDENTIAL_REQUEST_ACCOUNT_THREAT", "reason":
                      "An affirmative credential request, an action destination, and coercive account-threat language occur together."})
    if otp_phishing:
        rules.append({"id": "POC3_OTP_HARVESTING", "reason":
                      "An OTP disclosure request uses a reply or untrusted destination and is corroborated by credential-harvesting or coercive account-threat evidence."})

    sensitive_item_count = _poc3_r4_sensitive_item_count(text)

    # R4 confirms a direct attempt to obtain a secret from the recipient, or
    # a credential action paired with coercion and independent deception.
    # Routine code-delivery text, ordinary verification wording, and an
    # isolated "enter"/"verify" phrase remain warnings rather than verdicts.
    if (
        (credential_handoff and (not otp_request_without_additional_sensitive_data or otp_phishing))
        or (credential_evidence and suspicious_destination
            and (not otp_request_without_additional_sensitive_data or otp_phishing))
        or (contextual_credential_evidence and coercive_request_context and auth_conflict)
        or (contextual_credential_evidence and coercive_request_context and sensitive_item_count >= 2)
    ):
        rules.append({"id": "POC3_R4", "reason":
                      "Message requests sensitive credentials directly or pairs a credential action with a suspicious destination or corroborated coercion/identity conflict."})

    # Reuse the existing authenticated sender/display identity comparison; no
    # brand-specific exceptions are added for this prize rule.
    display_claim_mismatch = bool(
        display_name and sender_domain and any(
            re.search(rf"\b{re.escape(brand)}\b", display_name, re.I)
            and not any(sender_domain == domain or sender_domain.endswith("." + domain)
                        for domain in domains)
            for brand, domains in BRAND_DOMAINS.items()
        )
    )

    # Prize wording alone is not phishing. Keep the existing strong URL and
    # authentication corroborators, while requiring a fee request to be in
    # the same sentence as the prize claim/action.
    prize_claim = bool(_PRIZE_CLAIM_RE.search(text))
    prize_action = bool(_PRIZE_ACTION_RE.search(text))
    identity_verification_required = bool(_PRIZE_IDENTITY_REQUIRED_RE.search(text))
    sensitive_data_request = _has_prize_linked_sensitive_information_request(text)
    advance_fee_request = _has_prize_linked_advance_fee_request(text)
    unexpected_prize_claim = _is_unexpected_prize_claim(text)
    prize_action_links = _prize_associated_action_links(urls, text)
    action_link_present = bool(prize_action_links)
    sender_organization = _organization_domain(sender_domain)
    sender_action_domain_mismatch = bool(
        sender_organization
        and any(
            item.get("domain")
            and not _same_organization(str(item.get("domain") or ""), sender_organization)
            and not _is_verified_esp_tracking_destination(
                str(item.get("destination") or item.get("url") or "")
            )
            for item in prize_action_links
        )
    )
    organizer_mismatch = display_claim_mismatch
    # A claimed organizer is checked against the existing verified domain map.
    # The display name itself is not treated as proof of impersonation: a
    # mismatch must also be tied to authentication, destination, or collection
    # evidence before it can confirm phishing.
    verified_organizer_impersonation = bool(
        display_claim_mismatch
        and (auth_conflict or suspicious_destination or sensitive_data_request or advance_fee_request)
    )
    independent_deception = bool(
        suspicious_destination or auth_conflict or verified_organizer_impersonation
    )
    # A mismatch against the existing organizer-domain map is a review signal
    # on its own, never a phishing verdict. POC3_R2 third-party/tracking links
    # are intentionally excluded from this signal.
    suspicious_prize_context = display_claim_mismatch
    suspected_prize_phishing = bool(
        prize_claim
        and prize_action
        and unexpected_prize_claim
        and identity_verification_required
        and action_link_present
        and (organizer_mismatch or sender_action_domain_mismatch)
    )

    if prize_claim and prize_action:
        if (
            suspicious_destination
            or auth_conflict
            or advance_fee_request
            or (sensitive_data_request and independent_deception)
            or verified_organizer_impersonation
        ):
            rules.append({
                "id": "POC3_PRIZE_SCAM",
                "reason": "Prize claim with corroborated phishing evidence.",
            })
        elif suspected_prize_phishing:
            rules.append({
                "id": "POC3_SUSPECTED_PRIZE_PHISHING",
                "reason": (
                    "Unexpected prize claim requiring identity verification through an external "
                    "destination with inconsistent sender or organizer evidence."
                ),
            })
        elif (
            identity_verification_required
            or sensitive_data_request
            or suspicious_prize_context
        ):
            rules.append({
                "id": "POC3_PRIZE_IDENTITY_REVIEW",
                "reason": "A prize claim asks for identity or sensitive information but lacks the full corroboration for suspected phishing.",
            })

    # Security-alert language is not enough on its own. Require an action and
    # an independent indicator of deception, credential harvesting, or
    # authentication/identity conflict.
    if (_ACCOUNT_SECURITY_THREAT_RE.search(text) and action_request
            and (credential_handoff or credential_evidence and suspicious_destination
                 or suspicious_destination or auth_conflict)):
        rules.append({"id": "POC3_FAKE_SECURITY_ALERT", "reason":
                      "An account-security threat urges action and is corroborated by credential harvesting or independent identity/destination evidence."})

    # A known-brand sender/display mismatch is only an identity warning. It
    # becomes a confirmed impersonation rule when paired with a deceptive
    # action destination, explicit auth conflict, or direct credential handoff.
    if display_claim_mismatch and (
        (action_request and (strong_deceptive_url or auth_conflict))
        or credential_handoff
    ):
        rules.append({"id": "POC3_BRAND_IMPERSONATION", "reason":
                      "A claimed organization identity conflicts with sender/destination or authentication evidence during a sensitive action."})

    phone_unblock = _PHONE_UNBLOCK_RE.search(text)
    if phone_unblock and auth_conflict and action_request:
        rules.append({"id": "POC3_FAKE_SECURITY_ALERT", "reason":
                      "Urgent account-unblocking instructions include an action request and conflicting authentication evidence."})
    return rules


@lru_cache(maxsize=2)
def _load_model(filename: str) -> tuple[dict | None, str | None]:
    path = MODEL_DIR / filename
    try:
        value = joblib.load(path)
        return (value, None) if isinstance(value, dict) else (None, "Model artifact has an unsupported format")
    except Exception as exc:  # models are optional; rules can still run
        return None, f"{type(exc).__name__}: {exc}"


def _domain(address: str) -> str:
    parsed = parseaddr(address or "")[1]
    if "@" not in parsed:
        return ""
    return parsed.rsplit("@", 1)[1].strip().rstrip(".").casefold()


def _valid_domain(domain: str) -> bool:
    if not domain or len(domain) > 253:
        return False
    try:
        ascii_domain = domain.encode("idna").decode("ascii")
    except UnicodeError:
        return False
    labels = ascii_domain.split(".")
    return len(labels) >= 2 and all(
        1 <= len(label) <= 63
        and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label, re.I)
        for label in labels
    ) and bool(re.fullmatch(r"[a-z]{2,63}|xn--[a-z0-9-]{2,59}", labels[-1], re.I))


def _base_domain(domain: str) -> str:
    labels = domain.casefold().split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else domain.casefold()


def _extract_urls(text: str, html: str) -> list[dict[str, str]]:
    found: dict[str, dict[str, str]] = {}
    for raw in URL_RE.findall(text or ""):
        url = raw.rstrip(".,;:!?)]}")
        if url.lower().startswith("www."):
            url = "http://" + url
        found.setdefault(url, {"url": url, "display_text": "", "clickable": False})
    parser = LinkParser()
    try:
        parser.feed(html or "")
    except Exception:
        pass
    for link in parser.links:
        url = link["url"]
        if url.lower().startswith("www."):
            url = "http://" + url
        if urlsplit(url).scheme.lower() in {"http", "https"}:
            found[url] = {"url": url, "display_text": link["display_text"], "clickable": True}
    return list(found.values())


def _html_visible_text(html: str) -> str:
    parser = VisibleTextParser()
    try:
        parser.feed(html or "")
    except Exception:
        return ""
    return re.sub(r"\s+", " ", " ".join(parser.parts)).strip()


def _inspect_url(item: dict[str, str]) -> tuple[dict, list[str], int]:
    raw = item["url"]
    try:
        parsed = urlsplit(raw)
        host = (parsed.hostname or "").rstrip(".").casefold()
    except ValueError:
        parsed, host = urlsplit(""), ""
    reasons: list[str] = []
    points = 0
    if parsed.scheme.lower() not in {"http", "https"} or not host or not _valid_domain(host) and not _is_ip(host):
        reasons.append("URL destination could not be parsed or verified")
        points += 12
    if _is_ip(host):
        reasons.append("URL uses a direct IP address")
        points += 25
    if parsed.scheme.lower() == "http":
        reasons.append("URL does not use HTTPS")
        points += 5
    if host in SHORTENERS:
        reasons.append("URL uses a public shortening service; final destination is unverified")
        points += 10
    if host.startswith("xn--") or ".xn--" in host:
        reasons.append("URL contains an IDN/Punycode hostname")
        points += 15
    if len(host.split(".")) > 4:
        reasons.append("URL has an unusually deep subdomain structure")
        points += 8
    if parsed.username or parsed.password:
        reasons.append("URL contains user-info before the hostname")
        points += 20
    if len(parsed.query) > 240:
        reasons.append("URL has an unusually long query string")
        points += 8
    redirect_values = re.findall(r"(?:^|&)(?:url|redirect|redirect_uri|next|return_to)=([^&]+)", parsed.query, re.I)
    if redirect_values:
        reasons.append("URL contains a redirect-style parameter; its destination was not followed")
        points += 8
    shown = item.get("display_text", "")
    shown_match = re.search(r"(?:https?://)?(?:www\.)?([a-z0-9.-]+\.[a-z]{2,})", shown, re.I)
    if shown_match and _base_domain(shown_match.group(1)) != _base_domain(host):
        reasons.append("Displayed link text points to a different domain than the destination")
        points += 30
    return {"destination": raw, "display_text": shown, "domain": host or None,
            "https": parsed.scheme.lower() == "https", "reputation": "unverified",
            "indicators": reasons}, reasons, points


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _financial_action_destination_is_clean_https(destination: str) -> bool:
    """Validate URL structure without treating a different domain as malicious."""
    try:
        parsed = urlsplit(str(destination or ""))
        host = (parsed.hostname or "").casefold().rstrip(".")
        port = parsed.port
    except ValueError:
        return False
    return bool(
        parsed.scheme.casefold() == "https"
        and host
        and parsed.username is None
        and parsed.password is None
        and port in (None, 443)
        and _valid_domain(host)
        and not _is_ip(host)
    )


def _authentication(headers: dict, sender_domain: str) -> dict:
    normalized = {str(k).casefold().replace("_", "-"): str(v) for k, v in (headers or {}).items()}
    auth_text = " ".join(normalized.get(k, "") for k in ("authentication-results", "received-spf", "arc-authentication-results")).casefold()
    results = {}
    for method in ("spf", "dkim", "dmarc"):
        match = re.search(rf"\b{method}\s*[=:]\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", auth_text)
        results[method] = match.group(1) if match else "unknown"
    alignment = "unknown"
    if sender_domain and auth_text:
        candidates = re.findall(r"\b(?:header\.from|smtp\.mailfrom|header\.d)\s*=\s*([a-z0-9.-]+)", auth_text)
        if candidates:
            alignment = "aligned" if any(_base_domain(d) == _base_domain(sender_domain) for d in candidates) else "mismatch"
    return {**results, "alignment": alignment}


def _model_result(artifact: dict | None, text: str, mode: str) -> dict:
    if not artifact:
        return {"prediction": "unavailable", "decision_score": None,
                "confidence": None, "model_score_strength": "unavailable",
                "score_distance_from_threshold": None,
                "confidence_note": "Model artifact unavailable"}
    try:
        if mode == "phishing":
            full_text = text.casefold()
            word = artifact["word_vectorizer"].transform([full_text])
            char = artifact["char_vectorizer"].transform([full_text])
            from scipy.sparse import hstack
            features = hstack([word, char], format="csr")
            score = float(artifact["model"].decision_function(features)[0])
            threshold = float(artifact.get("decision_threshold", 0.0))
            predicted = score >= threshold
            prediction = "phishing" if predicted else "legitimate"
        else:
            features = artifact["vectorizer"].transform([text])
            score = float(artifact["model"].decision_function(features)[0])
            threshold = float(artifact.get("decision_threshold", 0.0))
            predicted = score >= threshold
            # Match the existing POC2 live-review band: a model score within
            # 0.30 of its decision threshold is uncertain, not a firm spam label.
            if abs(score - threshold) < 0.30:
                prediction = "review"
            else:
                prediction = "spam" if predicted else "non-spam"
        # LinearSVC margins are uncalibrated. Do not serialize a made-up
        # percentage in the legacy confidence field; expose distance from the
        # actual decision boundary as a categorical score-strength indicator.
        distance = abs(score - threshold)
        strength = "low" if distance < 0.30 else "moderate" if distance < 1.25 else "high"
        return {"prediction": prediction,
                "raw_prediction": ("phishing" if predicted else "legitimate") if mode == "phishing" else ("spam" if predicted else "non-spam"),
                "decision_score": round(score, 4), "confidence": None,
                "model_score_strength": strength,
                "score_distance_from_threshold": round(distance, 4),
                "confidence_note": "Uncalibrated LinearSVC decision margin; strength is categorical and is not a probability"}
    except Exception as exc:
        return {"prediction": "unavailable", "decision_score": None, "confidence": None,
                "model_score_strength": "unavailable", "score_distance_from_threshold": None,
                "confidence_note": f"Model inference failed: {type(exc).__name__}"}


def _category_result(subject: str, body: str) -> dict:
    artifact, error = _load_model("email_categorization_model.pkl")
    if not artifact:
        return {"categories": [], "status": "unavailable", "error": error}
    try:
        clean = build_poc4_feature_text(subject, body)
        word = artifact["word_vectorizer"].transform([clean])
        char = artifact["char_vectorizer"].transform([clean])
        from scipy.sparse import hstack
        features = hstack([word, char], format="csr")
        scores = artifact["model"].decision_function(features)[0]
        thresholds = artifact["threshold"]
        categories = threshold_poc4_categories(
            artifact["categories"], scores, thresholds
        )
        if not categories:
            return {"categories": [], "status": "uncertain", "error": None}
        categories = normalize_poc4_categories(categories, subject, body)
        return {"categories": categories, "status": "model prediction", "error": None}
    except Exception as exc:
        return {"categories": [], "status": "unavailable", "error": f"{type(exc).__name__}: {exc}"}


_POC3_FINANCIAL_CONTEXT_RE = re.compile(
    r"\b(?:funds?|money|deposit|inheritance|proceeds|remittance|wire transfer|"
    r"bank account|account number|beneficiar(?:y|ies)|next[- ]of[- ]kin|"
    r"claim(?:ing)? (?:the )?(?:fund|money|deposit|inheritance)|"
    r"transfer(?:red|ring)? (?:the )?(?:fund|money|amount|proceeds))\b", re.I,
)
_POC3_RECIPIENT_FINANCIAL_ACTION_RE = re.compile(
    r"\b(?:transfer|remit|wire|receive|claim|release|withdraw|collect|route|"
    r"move|deposit|hold|manage|act as|stand as|present (?:you|yourself)|"
    r"use your (?:name|account|identity)|provide|send|submit|supply)\b"
    r"[^.!?\n]{0,180}\b(?:your account|your bank|bank account|account number|"
    r"beneficiar(?:y|ies)|next[- ]of[- ]kin|relative|trustee|recipient|"
    r"funds?|money|deposit|inheritance|proceeds|identity|identification|"
    r"full name|personal details|swift|routing number)\b|"
    r"\b(?:your account|your bank|bank account|account number|beneficiar(?:y|ies)|"
    r"next[- ]of[- ]kin|trustee|recipient|funds?|money|deposit|inheritance|"
    r"proceeds|identity|identification|full name|personal details|swift|routing number)\b"
    r"[^.!?\n]{0,180}\b(?:transfer|remit|wire|receive|claim|release|withdraw|"
    r"collect|route|move|deposit|hold|manage|act as|stand as|present|use your|"
    r"provide|send|submit|supply)\b", re.I,
)
_POC3_EXPLICIT_FALSE_FINANCIAL_ROLE_RE = re.compile(
    r"\b(?:pretend|falsely|pose|stand in|present you as|use your name|"
    r"act as (?:the )?(?:next[- ]of[- ]kin|beneficiar(?:y|ies)|relative)|"
    r"claim (?:the )?(?:fund|account|money) as (?:a )?(?:relative|next[- ]of[- ]kin|beneficiar(?:y|ies))|"
    r"make you (?:the )?(?:beneficiar(?:y|ies)|next[- ]of[- ]kin)|"
    r"change the (?:ownership|beneficiar(?:y|ies)) (?:to|into) your name)\b", re.I,
)
_POC3_EXPLICIT_ILLICIT_FUNDS_RE = re.compile(
    r"\b(?:over[- ]?invoic\w*|divert(?:ed|ing)? funds?|embezzl\w*|misappropriat\w*|"
    r"siphon\w* funds?|stolen funds?|unrecorded funds?|conceal(?:ed|ing)? funds?|"
    r"funds? (?:were|was) illegally|corrupt(?:ion|ly) proceeds|"
    r"brib(?:e|ery) proceeds|funds? obtained through fraud)\b", re.I,
)
_POC3_ROUTINE_FINANCIAL_TRANSACTION_RE = re.compile(
    r"\b(?:transaction (?:alert|notice|confirmation)|payment (?:receipt|confirmation|received)|"
    r"amount (?:debited|credited)|statement for|invoice (?:number|attached|due)|"
    r"purchase confirmation|refund (?:processed|issued)|salary credited|"
    r"your (?:card|account) was (?:charged|credited))\b", re.I,
)

_POC3_EXPLICIT_FALSE_FINANCIAL_ROLE_RE = re.compile(
    _POC3_EXPLICIT_FALSE_FINANCIAL_ROLE_RE.pattern
    + r"|\b(?:your|the recipient'?s?)\s+name\b[^.!?\n]{0,100}"
      r"\b(?:shall|will|would|is\s+to\s+be)\s+(?:used|listed|recorded|presented|made|treated)\b"
      r"[^.!?\n]{0,70}\b(?:next[- ]of[- ]kin|beneficiar(?:y|ies)|heir|relative|trustee)\b"
    + r"|\b(?:use|using)\s+(?:your|the recipient'?s?)\s+name\b[^.!?\n]{0,70}"
      r"\b(?:as|for)\s+(?:the\s+)?(?:next[- ]of[- ]kin|beneficiar(?:y|ies)|heir|relative|trustee)\b"
    + r"|\b(?:my|your|his|her|their|whose|[a-z][a-z'-]*)\s+name\b[^.!?\n]{0,100}"
      r"\b(?:(?:shall|will|would)(?:\s+be)?|is\s+to\s+be)\s+(?:used|listed|recorded|presented)\b"
      r"[^.!?\n]{0,70}\b(?:next[- ]of[- ]kin|beneficiar(?:y|ies)|heir|relative|trustee)\b"
    + r"|\b(?:name|appoint|designate)\s+(?:you|your\s+name)\b[^.!?\n]{0,70}"
      r"\b(?:next[- ]of[- ]kin|beneficiar(?:y|ies)|heir|relative|trustee)\b",
    re.I,
)
_POC3_EXPLICIT_ILLICIT_FUNDS_RE = re.compile(
    _POC3_EXPLICIT_ILLICIT_FUNDS_RE.pattern
    + r"|\b(?:conceal\w*|divert\w*|misappropriat\w*|embezzl\w*|withhold\w*|undisclos\w*)\b"
      r"[^.!?\n]{0,90}\b(?:funds?|money|proceeds|assets?|deposit|inheritance)\b"
    + r"|\b(?:funds?|money|proceeds|assets?|deposit|inheritance)\b[^.!?\n]{0,90}"
      r"\b(?:conceal\w*|divert\w*|misappropriat\w*|embezzl\w*|withhold\w*|undisclos\w*|"
      r"unauthori[sz]ed|unreported|stolen|fraudulent)\b",
    re.I,
)


def _poc3_deceptive_financial_solicitation(text: str) -> bool:
    """Confirm only contextual deceptive solicitations for financial action."""
    content = _html_visible_text(str(text or ""))
    financial_context = bool(_POC3_FINANCIAL_CONTEXT_RE.search(content))
    recipient_financial_action = bool(_POC3_RECIPIENT_FINANCIAL_ACTION_RE.search(content))
    explicit_false_identity_role = bool(_POC3_EXPLICIT_FALSE_FINANCIAL_ROLE_RE.search(content))
    explicit_illicit_funds = bool(_POC3_EXPLICIT_ILLICIT_FUNDS_RE.search(content))
    routine_transaction_exclusion = bool(_POC3_ROUTINE_FINANCIAL_TRANSACTION_RE.search(content))
    return bool(
        financial_context
        and recipient_financial_action
        and (explicit_false_identity_role or explicit_illicit_funds)
        and not routine_transaction_exclusion
    )


_POC3_REVIEW_UNSOLICITED_CONTACT_RE = re.compile(
    r"\b(?:stranger|never met|do not know (?:you|each other)|contact(?:ed|ing) you|"
    r"got your (?:email|contact|address) from (?:the )?(?:internet|directory|web|profile))\b", re.I,
)
_POC3_REVIEW_SECRECY_COMMISSION_RE = re.compile(
    r"\b(?:strict(?:ly)? confidential|keep (?:this|the transaction|it) secret|"
    r"utmost secrecy|do not disclose|not tell anyone|commission|"
    r"share of (?:the )?(?:fund|money|amount|proceeds)|\d{1,2}\s?%\s+(?:of|for))\b", re.I,
)


def _poc3_unresolved_financial_action_review(text: str) -> bool:
    """Detect unresolved financial solicitations for Review, not confirmation."""
    content = _html_visible_text(str(text or ""))
    financial_context = bool(_POC3_FINANCIAL_CONTEXT_RE.search(content))
    recipient_action = bool(_POC3_RECIPIENT_FINANCIAL_ACTION_RE.search(content))
    routine_exclusion = bool(_POC3_ROUTINE_FINANCIAL_TRANSACTION_RE.search(content))
    confirmed_deception = _poc3_deceptive_financial_solicitation(content)
    direct_sensitive_request = _has_contextual_affirmative_sensitive_information_request(content)
    unsolicited_context = bool(_POC3_REVIEW_UNSOLICITED_CONTACT_RE.search(content))
    secrecy_or_commission = bool(_POC3_REVIEW_SECRECY_COMMISSION_RE.search(content))
    return bool(
        financial_context and recipient_action
        and not routine_exclusion and not confirmed_deception
        and (direct_sensitive_request or (unsolicited_context and secrecy_or_commission))
    )


def _poc3_legitimate_registration_purpose(
    purpose_text: str, authenticated_sender: bool,
) -> bool:
    """Require a specific, contextual onboarding workflow for this Safe path."""
    registration_workflow = bool(re.search(
        r"\b(?:complete|finish|continue|start|activate|verify|confirm|submit)\b"
        r"[^.!?\n]{0,70}\b(?:driver|courier|rider|delivery\s+partner)\s+"
        r"(?:registration|onboarding|profile)\b|"
        r"\b(?:complete|finish|continue|start|activate|verify|confirm)\b"
        r"[^.!?\n]{0,50}\b(?:account|profile)\s+(?:setup|registration|activation)\b|"
        r"\b(?:driver|courier|rider|delivery\s+partner)\s+"
        r"(?:registration|onboarding)\b", purpose_text, re.I,
    ))
    registration_status = bool(re.search(
        r"\b(?:pending|incomplete|complete|completed|finish|continue|submitted|received|approved|"
        r"activation required|awaiting verification|registration confirmed)\b", purpose_text, re.I,
    ))
    registration_detail = bool(re.search(
        r"\b(?:driver|courier|rider|delivery\s+partner|profile setup|account setup|"
        r"login credentials|registration reference|application reference)\b", purpose_text, re.I,
    ))
    # Bound both date components and clock fields; e.g. 15:99 is not a valid time.
    valid_registration_time = bool(re.search(
        r"\b(?:(?:0?[1-9]|[12]\d|3[01])[/-](?:0?[1-9]|1[0-2])(?:[/-](?:\d{2}|20\d{2}))?|"
        r"(?:0?[1-9]|1[0-2]):[0-5]\d\s*(?:am|pm)|(?:[01]?\d|2[0-3]):[0-5]\d)\b",
        purpose_text, re.I,
    ))
    registration_reference = bool(re.search(
        r"\b(?:registration|application|reference)\s*(?:id|number|no\.?|#|:|-)?\s*[A-Z0-9-]{5,}\b",
        purpose_text, re.I,
    ))
    return bool(
        registration_workflow and registration_status and registration_detail
        and (authenticated_sender or valid_registration_time or registration_reference)
    )


def classify_email(evidence: dict) -> dict:
    """Classify from shared purpose and security evidence in one ordered policy."""
    evidence_input = evidence if isinstance(evidence, dict) else {}
    poc2_result = evidence_input.get("poc2_result")
    poc3_result = evidence_input.get("poc3_result")
    subject = str(evidence_input.get("subject") or "")
    body = str(evidence_input.get("body") or "")
    headers = evidence_input.get("headers") if isinstance(evidence_input.get("headers"), dict) else {}
    security_context = evidence_input.get("security_context")
    p2 = poc2_result if isinstance(poc2_result, dict) else {}
    p3 = poc3_result if isinstance(poc3_result, dict) else {}
    context = security_context if isinstance(security_context, dict) else {}
    normalized_headers = {
        str(name).casefold().replace("_", "-").strip(): str(value).strip()
        for name, value in (headers or {}).items()
        if value is not None and str(value).strip()
    }
    text = f"{subject}\n{body}"
    # Purpose cues often split naturally across the subject and body (for
    # example, an event in the subject and its status/detail in the body).
    # Normalize only this purpose-evidence view; threat, credential,
    # authentication, URL, and financial-action checks retain `text`.
    purpose_text = " ".join(URL_RE.sub(" ", f"{subject} {body}").split())
    authentication_verification_message = _is_authentication_verification_message(subject, body)
    p2_prediction = str(p2.get("prediction") or p2.get("final_prediction") or "").casefold()
    p2_final = str(p2.get("final_prediction") or p2_prediction).casefold()
    p2_rule_code = str(p2.get("rule_code") or "").upper()
    p2_raw = str(p2.get("raw_prediction") or "").casefold()
    p3_prediction = str(p3.get("prediction") or "").casefold()
    evidence = p2.get("spam_evidence") if isinstance(p2.get("spam_evidence"), dict) else {}
    spam_evidence_complete_fields = all(
        key in evidence for key in ("unsolicited_intent", "bulk_distribution")
    )
    spam_keys = ("unsolicited_intent", "promotional_offer", "call_to_action", "bulk_distribution")
    spam_evidence_complete = all(evidence.get(key) is True for key in spam_keys)
    p2_raw_spam = p2_raw == "spam"
    p2_spam_claim = (
        p2_prediction == "spam"
        or p2_final == "spam"
    )
    poc3_rules_available = isinstance(context.get("poc3_rules"), list)
    rules = context.get("poc3_rules") if poc3_rules_available else []
    rule_ids = {
        str(rule.get("id") or "").upper()
        for rule in rules if isinstance(rule, dict) and rule.get("id")
    }
    sender_indicators_available = isinstance(context.get("sender_indicators"), list)
    sender_indicators = context.get("sender_indicators")
    sender_indicators = sender_indicators if isinstance(sender_indicators, list) else []
    urls = context.get("urls") if isinstance(context.get("urls"), list) else []
    try:
        attachment_count = int(context.get("attachment_count"))
    except (TypeError, ValueError):
        attachment_count = None
    authentication = context.get("authentication")
    authentication = authentication if isinstance(authentication, dict) else {}
    transaction_review = context.get("transaction_review_applied") is True
    sender_domain = str(context.get("sender_domain") or "").casefold()
    risk_level = str(context.get("risk_level") or "").casefold()
    sender_role_signal = context.get("sender_role_evidence")
    if not isinstance(sender_role_signal, dict):
        sender_role_signal = _sender_role_signal(
            context.get("sender_address", ""), authentication, headers or {}, sender_domain,
        )
    sender_role = str(sender_role_signal.get("role") or "unknown")

    def numeric(value):
        try:
            return float(value)
        except (TypeError, ValueError):
            return None

    def auth_passes():
        return (
            all(str(authentication.get(method) or "unknown").casefold() == "pass"
                for method in ("spf", "dkim", "dmarc"))
            and str(authentication.get("alignment") or "unknown").casefold() == "aligned"
        )

    auth_complete = auth_passes()
    auth_failure = any(
        str(authentication.get(method) or "unknown").casefold()
        in {"fail", "softfail", "permerror", "temperror", "policy"}
        for method in ("spf", "dkim", "dmarc")
    )
    auth_failure = auth_failure or _has_explicit_authentication_failure(headers or {})
    auth_mismatch = str(authentication.get("alignment") or "unknown").casefold() == "mismatch"
    credential_request_affirmative = context.get("credential_request_affirmative")
    if isinstance(credential_request_affirmative, bool):
        credential_request = credential_request_affirmative
    else:
        credential_request = bool(
            context.get("credential_request")
            or _has_affirmative_credential_disclosure_request(text)
        )
    otp_additional_sensitive_request = bool(
        authentication_verification_message
        and _has_affirmative_additional_sensitive_information_request(text)
    )
    otp_disclosure_request = _has_affirmative_otp_disclosure_request(text)
    otp_phishing = _otp_phishing_evidence(text, urls)
    otp_request_without_additional_sensitive_data = bool(
        otp_disclosure_request
        and not _has_affirmative_additional_sensitive_information_request(text)
    )
    # This is an additional routing warning only. Existing POC3 rules and
    # confirmed-threat checks retain their original evidence and precedence.
    credential_request = credential_request or otp_additional_sensitive_request
    brand_spoof = any(
        str(indicator).casefold().startswith("message claims ")
        and " identity but sender domain is " in str(indicator).casefold()
        for indicator in sender_indicators
    )
    known_malicious = (
        context.get("confirmed_malicious") is True
        or any("known malicious" in str(rule.get("reason") or "").casefold()
               for rule in rules if isinstance(rule, dict))
    )
    # A POC3 model-only result may be considered for a safe-purpose exception
    # only after the complete authentication and security context is evaluated.
    strong_phishing_rule_ids = {
        "POC3_R4", "POC3_R5", "POC3_PRIZE_SCAM",
        "POC3_FAKE_SECURITY_ALERT", "POC3_BRAND_IMPERSONATION",
    }
    p3_model_only = p3_prediction == "phishing" and not rules and not sender_indicators
    other_confirmed_rule_ids = strong_phishing_rule_ids.difference({"POC3_R4"})
    r4_is_unaffirmed_only = bool(
        "POC3_R4" in rule_ids
        and (not credential_request
             or (otp_request_without_additional_sensitive_data and not otp_phishing))
        and not rule_ids.intersection(other_confirmed_rule_ids)
        and not known_malicious
    )
    non_alignment_rules = rule_ids.difference({"POC3_R1", "POC3_R2", "POC3_R3"})
    if r4_is_unaffirmed_only:
        non_alignment_rules.discard("POC3_R4")
    # Treat an affirmative credential request paired with a clickable action
    # link and a concrete coercive account threat as corroborated deception.
    # This closes a gap where an otherwise unflagged lookalike login lure was
    # being sent to the default folder. A credential mention or link alone is
    # not enough to satisfy this condition.
    has_action_destination = any(
        isinstance(item, dict)
        and (item.get("clickable") is True or bool(item.get("url") or item.get("destination")))
        for item in urls
    )
    corroborated_credential_deception = bool(
        credential_request
        and has_action_destination
        and _poc3_r4_request_pressure_related(text)
    )
    confirmed_phishing = bool(
        known_malicious
        or context.get("confirmed_phishing_evidence") is True
        or context.get("confirmed_credential_harvesting") is True
        or otp_phishing
        or "POC3_OTP_HARVESTING" in rule_ids
        or (credential_request and _is_direct_credential_handoff(text)
            and not otp_request_without_additional_sensitive_data)
        or corroborated_credential_deception
        or rule_ids.intersection(other_confirmed_rule_ids)
        or ("POC3_R4" in rule_ids and not r4_is_unaffirmed_only)
    )
    # POC3's decision margin is uncalibrated, so a Phishing prediction or a
    # high aggregate risk level alone is not confirmation. Promote the POC3
    # result into the security-priority gate only when POC3 also carries the
    # analyzer's independently corroborated phishing evidence.
    poc3_confirmed_high_risk = bool(
        p3_prediction == "phishing"
        and (
            context.get("confirmed_phishing_evidence") is True
            or context.get("confirmed_credential_harvesting") is True
            or known_malicious
            or rule_ids.intersection(other_confirmed_rule_ids)
            or ("POC3_R4" in rule_ids and not r4_is_unaffirmed_only)
        )
    )

    # Build the shared security state once. R1 is affirmative alignment
    # context. R2/R3 and an unaffirmed R4 are weak signals; Review requires
    # independent corroboration for them.
    url_has_indicators = any(
        isinstance(item, dict) and bool(item.get("indicators"))
        for item in urls
    )
    security_points = numeric(context.get("security_risk_points"))
    risk_score = numeric(context.get("risk_score"))
    long_query_names = {
        "url has an unusually long query string",
        "long_query_string",
    }
    has_long_query = False
    long_query_count = 0
    only_https_long_query = bool(urls)
    for item in urls:
        if not isinstance(item, dict):
            only_https_long_query = False
            continue
        indicators = item.get("indicators") if isinstance(item.get("indicators"), list) else []
        normalized_indicators = {str(value).casefold() for value in indicators}
        if normalized_indicators.intersection(long_query_names):
            has_long_query = True
            long_query_count += 1
        if not normalized_indicators.issubset(long_query_names):
            only_https_long_query = False
        destination = str(item.get("destination") or item.get("url") or "")
        try:
            is_https = urlsplit(destination).scheme.casefold() == "https"
        except ValueError:
            is_https = False
        if item.get("https") is not True or not is_https:
            only_https_long_query = False

    # A long HTTPS query is an audit indicator, not an independent security
    # finding. This routing-only interpretation does not clear any other URL,
    # authentication, sender, credential, or model warning.
    long_query_only_https_signal = bool(has_long_query and only_https_long_query)
    # Shared security facts for routing exceptions. Exception-specific purpose,
    # URL, and authentication gates remain separate below.
    shared_security_baseline = {
        "authentication_passes_aligned": auth_complete,
        "poc3_rule_flags_clear": not rules,
        "high_risk_url_indicators_clear": not url_has_indicators or long_query_only_https_signal,
        "sender_reply_warnings_clear": not sender_indicators,
        "credential_warnings_clear": not credential_request,
        "transaction_review_clear": not transaction_review,
    }
    # The long-query carve-out is tied to explicit Authentication-Results
    # evidence for DMARC header.from. Generic context alignment is not enough.
    dmarc_header_from_aligned = _dmarc_header_from_aligned(headers or {}, sender_domain)
    long_query_exception = bool(
        has_long_query
        and only_https_long_query
        and p2_prediction == "non-spam"
        and p2_final == "non-spam"
        and p3_prediction == "legitimate"
        and shared_security_baseline["poc3_rule_flags_clear"]
        and poc3_rules_available
        and shared_security_baseline["sender_reply_warnings_clear"]
        and sender_indicators_available
        and shared_security_baseline["transaction_review_clear"]
        and spam_evidence_complete_fields
        and evidence.get("unsolicited_intent") is False
        and shared_security_baseline["credential_warnings_clear"]
        and shared_security_baseline["authentication_passes_aligned"]
        and shared_security_baseline["high_risk_url_indicators_clear"]
        and dmarc_header_from_aligned
        and context.get("all_destinations_align") is True
        and security_points is not None
        and abs(security_points - 8.0 * long_query_count) < 0.001
    )
    destinations = context.get("all_destinations_align")
    clickable_urls = any(
        isinstance(item, dict) and item.get("clickable") is True for item in urls
    )
    # A third-party destination can be cleared only for the documented
    # SendGrid click-tracking signature. All email-specific safety conditions
    # are rechecked here; a domain difference alone never qualifies.
    esp_tracking_urls_valid = bool(urls)
    external_https_urls_valid = bool(urls)
    has_verified_esp_destination = False
    has_external_clickable_destination = False
    for item in urls:
        if not isinstance(item, dict):
            esp_tracking_urls_valid = False
            external_https_urls_valid = False
            continue
        destination = str(item.get("destination") or item.get("url") or "")
        try:
            parsed_destination = urlsplit(destination)
            destination_host = (parsed_destination.hostname or "").casefold().rstrip(".")
            destination_port = parsed_destination.port
        except ValueError:
            esp_tracking_urls_valid = False
            external_https_urls_valid = False
            continue
        indicators = item.get("indicators") if isinstance(item.get("indicators"), list) else []
        normalized_indicators = {str(value).casefold() for value in indicators}
        destination_is_https = (
            parsed_destination.scheme.casefold() == "https"
            and item.get("https") is True
        )
        no_other_url_indicators = not normalized_indicators.difference(long_query_names)
        if (
            not destination_is_https
            or not no_other_url_indicators
        ):
            esp_tracking_urls_valid = False
            external_https_urls_valid = False
        is_sender_aligned = _same_organization(
            destination_host, _organization_domain(sender_domain)
        )
        if item.get("clickable") is True and not is_sender_aligned:
            has_external_clickable_destination = True
            if _is_verified_esp_tracking_destination(destination):
                has_verified_esp_destination = True
            else:
                esp_tracking_urls_valid = False
        elif item.get("clickable") is not True and not is_sender_aligned:
            # A non-clickable/extracted text URL cannot explain a clickable
            # destination-alignment difference and remains unresolved.
            esp_tracking_urls_valid = False
        if parsed_destination.username is not None or parsed_destination.password is not None:
            esp_tracking_urls_valid = False
            external_https_urls_valid = False
        if destination_port not in (None, 443):
            esp_tracking_urls_valid = False
            external_https_urls_valid = False
        if not _valid_domain(destination_host) or _is_ip(destination_host):
            external_https_urls_valid = False

    esp_tracking_alignment_exception = bool(
        clickable_urls
        and has_verified_esp_destination
        and esp_tracking_urls_valid
        and shared_security_baseline["high_risk_url_indicators_clear"]
        and p3_prediction == "legitimate"
        and poc3_rules_available
        and shared_security_baseline["poc3_rule_flags_clear"]
        and p2_prediction == "non-spam"
        and p2_final == "non-spam"
        and not p2_spam_claim
        and spam_evidence_complete_fields
        and evidence.get("unsolicited_intent") is False
        and evidence.get("bulk_distribution") is False
        and sender_indicators_available
        and shared_security_baseline["sender_reply_warnings_clear"]
        and shared_security_baseline["credential_warnings_clear"]
        and not brand_spoof
        and not known_malicious
        and shared_security_baseline["authentication_passes_aligned"]
        and not auth_failure
        and not auth_mismatch
        and dmarc_header_from_aligned
        and not _has_explicit_authentication_failure(headers or {})
        and _all_passing_dmarc_header_from_domains_align(headers or {}, sender_domain)
        and shared_security_baseline["transaction_review_clear"]
        and not INBOX_THREAT_CONFLICT_RE.search(text)
        and context.get("sender_domain_syntax") == "valid"
        and security_points is not None
        and security_points == 8.0 * long_query_count
        and risk_score is not None
        and risk_score == security_points
        and risk_level not in {"high", "critical"}
    )
    # Permit an ordinary, external HTTPS destination to stop blocking routing
    # only after POC3 and all independent security/auth checks are clean. This
    # does not trust the destination; it only removes the domain-difference
    # conflict. Any URL risk indicator beyond the separately approved
    # long-query exception remains blocking.
    external_https_alignment_exception = bool(
        has_external_clickable_destination
        and external_https_urls_valid
        and shared_security_baseline["high_risk_url_indicators_clear"]
        and (not has_long_query or long_query_exception)
        and p3_prediction == "legitimate"
        and poc3_rules_available
        and shared_security_baseline["poc3_rule_flags_clear"]
        and p2_prediction == "non-spam"
        and p2_final == "non-spam"
        and not p2_spam_claim
        and spam_evidence_complete_fields
        and evidence.get("unsolicited_intent") is False
        and evidence.get("bulk_distribution") is False
        and sender_indicators_available
        and shared_security_baseline["sender_reply_warnings_clear"]
        and shared_security_baseline["credential_warnings_clear"]
        and not brand_spoof
        and not known_malicious
        and shared_security_baseline["authentication_passes_aligned"]
        and not auth_failure
        and not auth_mismatch
        and not _has_explicit_authentication_failure(headers or {})
        and _all_passing_dmarc_header_from_domains_align(headers or {}, sender_domain)
        and shared_security_baseline["transaction_review_clear"]
        and not INBOX_THREAT_CONFLICT_RE.search(text)
        and context.get("sender_domain_syntax") == "valid"
        and bool(sender_domain)
        and security_points is not None
        and security_points == 8.0 * long_query_count
        and risk_score is not None
        and risk_score == security_points
        and risk_level not in {"high", "critical"}
    )
    # Long query strings remain visible in URL audit output but are not a
    # security warning by themselves. Any other URL indicator still blocks.
    blocking_url_indicators = bool(
        url_has_indicators
        and not (long_query_only_https_signal
                 or long_query_exception or esp_tracking_alignment_exception
                 or external_https_alignment_exception)
    )
    effective_security_points = (
        max(0.0, security_points - 8.0 * long_query_count)
        if (long_query_only_https_signal or long_query_exception
            or esp_tracking_alignment_exception
            or external_https_alignment_exception) and security_points is not None
        else security_points
    )
    destination_domain_difference = bool(
        clickable_urls
        and destinations not in (True, "no_clickable_links")
        and not esp_tracking_alignment_exception
        and not external_https_alignment_exception
    )
    sender_identity_warning = any(
        re.search(r"differs|mismatch|impersonat|claims .* identity|punycode|invalid syntax", str(item), re.I)
        for item in sender_indicators
    )
    sensitive_financial_destination_action = bool(
        destination_domain_difference
        and INBOX_FINANCIAL_ACTION_CONTEXT_RE.search(text)
        and _ACTION_REQUEST_RE.search(text)
    )
    # A third-party HTTPS domain is not a warning on its own. It becomes an
    # unresolved concern only when another independent security indicator is
    # present; suspicious URL structures remain blocking above.
    unresolved_destination = bool(
        destination_domain_difference
        and (blocking_url_indicators or auth_failure or auth_mismatch
             or credential_request or brand_spoof or sender_identity_warning)
    )
    p3_ml_security_ready = bool(
        p3_model_only
        and shared_security_baseline["poc3_rule_flags_clear"]
        and shared_security_baseline["sender_reply_warnings_clear"]
        and shared_security_baseline["credential_warnings_clear"]
        and not auth_failure
        and not auth_mismatch
        and not _has_explicit_authentication_failure(headers or {})
        and shared_security_baseline["authentication_passes_aligned"]
        and dmarc_header_from_aligned
        and shared_security_baseline["high_risk_url_indicators_clear"]
        and not blocking_url_indicators
        and not unresolved_destination
        and p2_prediction in {"non-spam", "ham", "legitimate", "review"}
        and p2_final in {"non-spam", "ham", "legitimate", "review"}
        and not p2_spam_claim
        and all(key in evidence for key in spam_keys)
        and evidence.get("unsolicited_intent") is False
        and not spam_evidence_complete
        and effective_security_points is not None
        and effective_security_points < PHISHING_RISK_THRESHOLD
        and not INBOX_THREAT_CONFLICT_RE.search(text)
    )
    # Evaluate one shared role/authentication clearance after all current
    # security signals are available. A role can corroborate purpose but can
    # never establish safety or purpose by itself.
    sender_role_security_ready = bool(
        sender_role in {"operational_transactional", "broadcast_promotional"}
        and sender_role_signal.get("authenticated_aligned") is True
        and p2_prediction == "non-spam"
        and p2_final == "non-spam"
        and not p2_spam_claim
        and spam_evidence_complete_fields
        and evidence.get("unsolicited_intent") is False
        and evidence.get("bulk_distribution") is False
        and poc3_rules_available
        and shared_security_baseline["poc3_rule_flags_clear"]
        and sender_indicators_available
        and shared_security_baseline["sender_reply_warnings_clear"]
        and shared_security_baseline["credential_warnings_clear"]
        and not brand_spoof
        and not known_malicious
        and not auth_failure
        and not auth_mismatch
        and not _has_explicit_authentication_failure(headers or {})
        and shared_security_baseline["authentication_passes_aligned"]
        and dmarc_header_from_aligned
        and shared_security_baseline["high_risk_url_indicators_clear"]
        and not blocking_url_indicators
        and not unresolved_destination
        and shared_security_baseline["transaction_review_clear"]
        and not INBOX_THREAT_CONFLICT_RE.search(text)
        and security_points == 0
        and risk_score is not None
        and risk_score < PHISHING_RISK_THRESHOLD
        and risk_level not in {"high", "critical"}
        and (
            p3_prediction == "legitimate"
            or p3_ml_security_ready
        )
    )
    # An ML phishing prediction accompanied by missing/failed/misaligned
    # authentication or any independent security warning is escalated to
    # Phishing. Only the explicit safe-authentication case continues.
    # An ML-only POC3 prediction is a warning, not a confirmed verdict. If it
    # fails the narrow resolution checks, it proceeds to Stage 3 Review; rule-
    # confirmed threats were already handled by the Stage 1 gate above.
    # Purpose and promotional evidence are computed once and then consumed by
    # Stage 2; headers and weak individual phrases never establish purpose.
    # Only delivery-style wording is purpose evidence. Disclosure requests
    # remain guarded independently by credential and POC3 threat checks.
    otp_delivery = bool(INBOX_DELIVERED_CODE_RE.search(text))
    corroborated_otp_delivery = otp_delivery and auth_complete
    protective_security_notice = bool(
        INBOX_AUTH_CODE_TERM_RE.search(text)
        and re.search(r"\b(?:service|provider|we|our team)\s+will\s+never\s+(?:ask|request)\b", text, re.I)
        and re.search(r"\b(?:share|disclose|tell|give)\b.{0,35}\b(?:otp|code|password|pin|recovery)\b", text, re.I)
    )
    correspondence_only = bool(
        INBOX_CORRESPONDENCE_RE.search(purpose_text)
        and INBOX_CORRESPONDENCE_CONTEXT_RE.search(purpose_text)
        and not (
            INBOX_BOOKING_SUBJECT_RE.search(purpose_text)
            or INBOX_BILL_TYPE_RE.search(purpose_text)
            or INBOX_TRANSACTION_STATUS_RE.search(purpose_text)
            or INBOX_COMMERCE_LIFECYCLE_RE.search(purpose_text)
            or INBOX_ACADEMIC_SUBJECT_RE.search(purpose_text)
            or INBOX_ACCOUNT_COMPLETION_RE.search(purpose_text)
            or INBOX_ACCOUNT_CORROBORATION_RE.search(purpose_text)
        )
    )
    operational_detail = bool(
        INBOX_OPERATIONAL_RE.search(purpose_text)
        and re.search(
            r"\b(?:reference|ref(?:erence)?\s*(?:number|no\.?|#)?|txn|transaction\s+id|"
            r"tracking\s*(?:id|number)|awb|pnr|booking\s*(?:id|reference|number)|"
            r"invoice\s*(?:id|number|no\.?|#)|amount|account\s+ending)\b",
            purpose_text, re.I,
        )
    )
    base_primary_purpose_signal = bool(
        (_corroborated_primary_purpose(purpose_text, cross_field=True) and not correspondence_only)
        or corroborated_otp_delivery
        or operational_detail
        or (authentication_verification_message and auth_complete)
        or protective_security_notice
        or (
            re.search(r"\b(?:course|completion|training|professional)\b", text, re.I)
            and re.search(r"\bcertificate\b", text, re.I)
            and re.search(r"\b(?:available|ready|issued|completed|download)\b", text, re.I)
        )
    )
    account_event_corroborated = bool(
        (INBOX_ACCOUNT_EVENT_RE.search(purpose_text)
         or INBOX_ACCOUNT_CORROBORATION_RE.search(purpose_text))
        and INBOX_EVENT_CONTEXT_RE.search(purpose_text)
    )
    has_thread_context = bool(
        normalized_headers.get("in-reply-to") or normalized_headers.get("references")
    )
    threaded_correspondence = bool(
        has_thread_context
        and INBOX_REPLY_CONTENT_RE.search(body)
        and INBOX_CORRESPONDENCE_CONTEXT_RE.search(body)
    )
    contextual_correspondence = bool(
        re.search(r"\b(?:project|team|meeting|schedule|shift|course|family|weekend|dinner|lunch|agenda|requirements)\b", purpose_text, re.I)
        and re.search(r"\b(?:discuss(?:ed)?|uploaded|attached|scheduled|moved|comments?|review|contact|share|send|works?)\b", purpose_text, re.I)
    )
    personal_exchange = bool(
        re.search(r"\b(?:place|time|Saturday|Sunday|weekend|family|dinner|lunch)\b", purpose_text, re.I)
        and re.search(r"\b(?:discussed|let me know|thanks?|thank you for your message|appreciate|see you|works for you|photos shared|family update)\b", purpose_text, re.I)
    )
    academic_contextual_purpose = bool(
        re.search(r"\b(?:university|college|campus|student|faculty|course|lecture|exam|examination|attendance|academic|class)\b", purpose_text, re.I)
        and re.search(r"\b(?:schedule|timetable|assignment|submission|room|venue|attendance|notice|update|procedure|feedback|invigilation|result|reviewed|published)\b", purpose_text, re.I)
    )
    informational_correspondence = bool(
        re.search(r"\b(?:training|awareness|policy|procedure|guidance)\b", purpose_text, re.I)
        and re.search(r"\b(?:discussed|reviewed|covered|explained|shared)\b", purpose_text, re.I)
    )
    base_primary_purpose_signal = bool(
        base_primary_purpose_signal or account_event_corroborated
        or threaded_correspondence or contextual_correspondence or personal_exchange
        or academic_contextual_purpose or informational_correspondence
    )
    offer_signal = bool(
        evidence.get("promotional_offer")
        or _PROMO_OFFER_RE.search(purpose_text)
        or INBOX_STRONG_OFFER_RE.search(purpose_text)
    )
    strong_offer_signal = bool(INBOX_STRONG_OFFER_RE.search(purpose_text))
    cta_signal = bool(
        evidence.get("call_to_action")
        or _PROMO_CTA_RE.search(purpose_text)
        or INBOX_PROMO_CTA_EXTRA_RE.search(purpose_text)
    )
    newsletter_content = bool(INBOX_PROMO_NEWSLETTER_CATEGORY_RE.search(purpose_text))
    campaign_content = bool(INBOX_PROMO_CAMPAIGN_RE.search(purpose_text))
    product_announcement = bool(
        INBOX_PRODUCT_ANNOUNCEMENT_RE.search(purpose_text)
        and re.search(
            r"\b(?:announc(?:e|ement)|launch|release|introducing|new\s+(?:product|feature)|"
            r"now\s+available|what(?:'s|\s+is)\s+new)\b",
            purpose_text, re.I,
        )
    )
    footer_signal = bool(INBOX_MARKETING_FOOTER_RE.search(purpose_text))
    precedence_bulk = bool({"bulk", "list"}.intersection(re.split(
        r"[\s,;]+", normalized_headers.get("precedence", "").casefold()
    )))
    recognized_campaign_header = bool(
        _valid_list_unsubscribe(normalized_headers)
        or normalized_headers.get("list-unsubscribe-post")
        or normalized_headers.get("list-id")
        or precedence_bulk
        or any(
            value and (
                name in INBOX_CAMPAIGN_HEADER_NAMES
                or name.startswith(("x-campaign-", "x-mc-", "x-mailchimp-", "x-mailgun-"))
            )
            for name, value in normalized_headers.items()
        )
    )
    independent_promotional_content = bool(
        newsletter_content or campaign_content or product_announcement
        or strong_offer_signal or (offer_signal and cta_signal)
    )
    subscription_plan_offer = bool(
        INBOX_SUBSCRIPTION_PLAN_RE.search(purpose_text)
        and INBOX_SUBSCRIPTION_PROMO_DETAIL_RE.search(purpose_text)
    )
    # Targeted generic subscription-plan language covers offers such as a
    # premium plan with pricing or an offer detail. It does not accept a
    # subscription mention or unsubscribe footer by itself.
    independent_promotional_content = bool(
        independent_promotional_content or subscription_plan_offer
    )
    independent_content_categories = sum((
        bool(newsletter_content or campaign_content or product_announcement or subscription_plan_offer),
        offer_signal,
        cta_signal,
        footer_signal,
    ))
    multi_cue_marketing = bool(
        independent_promotional_content and independent_content_categories >= 2
    )
    header_backed_marketing = bool(
        recognized_campaign_header
        and independent_promotional_content
    )
    distribution_backed_newsletter = bool(
        evidence.get("bulk_distribution") is True and newsletter_content
    )
    dedicated_sender_footer = bool(
        sender_role_security_ready
        and sender_role == "broadcast_promotional"
        and footer_signal
        and independent_promotional_content
    )
    corroborated_operational_content = bool(
        (
        INBOX_OPERATIONAL_RE.search(purpose_text)
        and (operational_detail or INBOX_EVENT_CONTEXT_RE.search(purpose_text))
        )
        or corroborated_otp_delivery
        or (
            INBOX_ACCOUNT_COMPLETION_RE.search(purpose_text)
            and INBOX_EVENT_CONTEXT_RE.search(purpose_text)
        )
        or (
            INBOX_ACCOUNT_EVENT_RE.search(purpose_text)
            and INBOX_EVENT_CONTEXT_RE.search(purpose_text)
        )
        or (
            _corroborated_primary_purpose(purpose_text, cross_field=True)
            and not INBOX_CORRESPONDENCE_RE.search(purpose_text)
            and not INBOX_ACADEMIC_SUBJECT_RE.search(purpose_text)
        )
        or account_event_corroborated
    )
    sender_role_primary_purpose = bool(
        sender_role_security_ready
        and sender_role == "operational_transactional"
        and corroborated_operational_content
    )
    primary_purpose_signal = bool(base_primary_purpose_signal or sender_role_primary_purpose)
    base_promotional_purpose = bool(
        header_backed_marketing
        or distribution_backed_newsletter
        or dedicated_sender_footer
        or (
            independent_promotional_content
            and independent_content_categories >= 2
        )
    )
    sender_role_promotional_purpose = bool(
        sender_role_security_ready
        and sender_role == "broadcast_promotional"
        and independent_promotional_content
    )
    promotional_purpose = bool(base_promotional_purpose or sender_role_promotional_purpose)
    # Broader purpose recognition for messages whose meaning is supported by
    # multiple content/context cues but missed the narrower legacy patterns.
    # Campaign structure is only corroborating evidence; visible marketing
    # content is still required.
    contextual_transaction_event = bool(
        INBOX_TRANSACTION_STATUS_RE.search(purpose_text)
        or INBOX_COMMERCE_LIFECYCLE_RE.search(purpose_text)
        or INBOX_BILL_TYPE_RE.search(purpose_text)
        or INBOX_ROUTINE_PURPOSE_EVENT_RE.search(purpose_text)
        or (INBOX_BOOKING_SUBJECT_RE.search(purpose_text)
            and INBOX_BOOKING_STATUS_RE.search(purpose_text))
    )
    contextual_transaction_detail = bool(
        INBOX_COMMERCE_DETAIL_RE.search(purpose_text)
        or INBOX_BILL_DETAIL_RE.search(purpose_text)
        or INBOX_BOOKING_DETAIL_RE.search(purpose_text)
        or INBOX_EVENT_CONTEXT_RE.search(purpose_text)
        or INBOX_ROUTINE_PURPOSE_DETAIL_RE.search(purpose_text)
    )
    contextual_transaction_purpose = bool(
        contextual_transaction_event and contextual_transaction_detail
    )
    # Targeted purpose vocabulary broadens event recognition, but still needs
    # an independent reference, amount, date, or lifecycle detail. It only
    # contributes purpose evidence; final Safe routing retains authentication,
    # sender, URL, POC3, POC2, and other security gates.
    keyword_routine_purpose = contextual_transaction_purpose
    primary_purpose_signal = bool(primary_purpose_signal or keyword_routine_purpose)
    corroborated_operational_content = bool(
        corroborated_operational_content or keyword_routine_purpose
    )
    contextual_support_purpose = bool(
        INBOX_SUPPORT_CASE_RE.search(purpose_text)
        and INBOX_SUPPORT_CASE_DETAIL_RE.search(purpose_text)
    )
    account_subject_context = bool(re.search(
        r"\b(?:account|profile|subscription|service|login|sign[- ]in|security)\b"
        r".{0,35}\b(?:notice|notification|update|status|activity|verification|alert|confirmation)\b",
        subject, re.I,
    ))
    account_body_state = bool(re.search(
        r"\b(?:account|profile|subscription|service|login|sign[- ]in)\b"
        r".{0,45}\b(?:active|updated|verified|created|renewed|completed|confirmed|ready|available)\b",
        body, re.I,
    ))
    contextual_account_purpose = bool(
        account_subject_context and account_body_state
    )
    collaboration_topic = bool(re.search(
        r"\b(?:team|project|meeting|agenda|draft|notes|assignment|interview|internship|job|course|class)\b",
        text, re.I,
    ))
    collaboration_detail = bool(re.search(
        r"\b(?:notes?|draft|agenda|report|assignment|interview|meeting|schedule|deliverable|minutes|comments?)\b",
        text, re.I,
    ))
    collaboration_action = bool(re.search(
        r"\b(?:thanks\s+for\s+sharing|attached\s+is|i(?:'|â€™)ll\s+(?:send|share|review|update)|"
        r"i\s+will\s+(?:send|share|review|update)|please\s+review|we\s+discussed|"
        r"let\s+me\s+know|scheduled|assigned|due\s+(?:on|by))\b",
        text, re.I,
    ))
    contextual_work_purpose = bool(
        collaboration_topic and collaboration_detail and collaboration_action
    )
    contextual_primary_purpose = bool(
        keyword_routine_purpose
        or contextual_transaction_purpose
        or contextual_support_purpose
        or contextual_account_purpose
        or contextual_work_purpose
        or personal_exchange
        or academic_contextual_purpose
        or informational_correspondence
        or threaded_correspondence
    )
    # Campaign structure and a single weak CTA/offer phrase are not enough to
    # establish promotional purpose. Reuse the independent content signal so
    # this path has the same content standard as the other promotion rules.
    corroborating_campaign_context = bool(
        newsletter_content or campaign_content or product_announcement
        or independent_content_categories >= 2
    )
    corroborated_campaign_purpose = bool(
        not contextual_primary_purpose
        and recognized_campaign_header
        and footer_signal
        and independent_promotional_content
        and corroborating_campaign_context
    )
    contextual_promotional_purpose = bool(
        not contextual_primary_purpose
        and (
            corroborated_campaign_purpose
            or (independent_promotional_content and independent_content_categories >= 2)
        )
    )
    corroborated_correspondence = bool(
        INBOX_CORRESPONDENCE_RE.search(purpose_text)
        and (
            INBOX_ACADEMIC_DETAIL_RE.search(purpose_text)
            or INBOX_CORRESPONDENCE_CONTEXT_RE.search(purpose_text)
        )
        or threaded_correspondence or contextual_correspondence or personal_exchange
        or academic_contextual_purpose or informational_correspondence
    )
    contextual_purpose_type = (
        "primary" if (primary_purpose_signal or corroborated_correspondence
                      or contextual_primary_purpose)
        else "promotional" if (promotional_purpose or contextual_promotional_purpose)
        else None
    )
    p2_unsolicited = bool(
        evidence.get("unsolicited_intent")
        or INBOX_EXPLICIT_UNSOLICITED_RE.search(text)
    )
    p2_bulk = bool(evidence.get("bulk_distribution"))
    p2_safe_evidence_resolution = bool(
        (primary_purpose_signal or promotional_purpose)
        and all(key in evidence for key in spam_keys)
        and evidence.get("unsolicited_intent") is False
        and not spam_evidence_complete
    )
    p2_review_signal = p2_prediction == "review" and not p2_safe_evidence_resolution
    p2_raw_spam_signal = p2_raw_spam and not p2_safe_evidence_resolution and not spam_evidence_complete
    # R2 now means a valid, recipient-directed action link mismatches the
    # sender organization. R3 now means that institutional action came from
    # public webmail. Neither signal is decisive alone; pair a structural
    # signal with a separate model, sender/authentication, or other rule cue.
    sender_action_text = _r2_primary_content(text)
    r2_organization = _organization_domain(sender_domain)
    destination_signal = bool(
        "POC3_R2" in rule_ids and r2_organization
        and any(
            isinstance(item, dict)
            and _r2_security_sensitive_action_context(item, text)
            and any(
                _valid_domain(domain) and not _same_organization(domain, r2_organization)
                for domain in _r2_destination_domains(item)
            )
            for item in urls
        )
    )
    sender_signal = bool(
        "POC3_R3" in rule_ids
        and sender_domain in _FREE_WEBMAIL_DOMAINS
        and _INSTITUTIONAL_CONTEXT_RE.search(sender_action_text)
        and _has_recipient_directed_security_action(sender_action_text)
    )
    # POC2 promotional/spam uncertainty is not phishing-specific corroboration.
    # Its independent promotional Review path remains in the ordered routing chain.
    # Authentication failure/misalignment is a useful warning, but it is
    # not phishing-specific evidence by itself. Pair the model warning only
    # with a supported identity-claim conflict or action-link/sender signal.
    independent_identity_signal = bool(brand_spoof)
    corroborated_weak_security_candidate = bool(
        (destination_signal and (
            sender_signal or p3_prediction == "phishing"
            or independent_identity_signal
        ))
        or (sender_signal and (
            destination_signal or p3_prediction == "phishing"
            or independent_identity_signal
        ))
        or (p3_prediction == "phishing" and independent_identity_signal)
    )
    purpose_cue = bool(
        primary_purpose_signal
        or INBOX_OPERATIONAL_RE.search(text)
        or INBOX_ACCOUNT_EVENT_RE.search(text)
    )
    sender_role_conflict = bool(
        (sender_role == "operational_transactional"
         and independent_promotional_content
         and base_primary_purpose_signal
         and not corroborated_operational_content)
        or (sender_role == "broadcast_promotional" and base_primary_purpose_signal)
    )
    sender_role_signal.update({
        "purpose_corroborated": bool(sender_role_primary_purpose or sender_role_promotional_purpose),
        "purpose_type": (
            "operational" if sender_role_primary_purpose else
            "promotional" if sender_role_promotional_purpose else None
        ),
        "routing_eligible": bool(
            sender_role_security_ready
            and (sender_role_primary_purpose or sender_role_promotional_purpose)
            and not sender_role_conflict
        ),
    })
    context["sender_role_evidence"] = sender_role_signal
    bank_name_context = bool(re.search(
        r"\b(?:sbi|state bank of india|canara bank|hdfc bank|icici bank|axis bank|"
        r"bank of baroda|union bank|kotak|pnb)\b", purpose_text, re.I,
    ))
    bank_event_context = bool(
        re.search(r"\b(?:bank|banking|account|card)\s+(?:statement|balance|transaction|debit|credit|alert|notification)\b", purpose_text, re.I)
        or INBOX_TRANSACTION_STATUS_RE.search(purpose_text)
        or (INBOX_ISSUED_BILL_RE.search(purpose_text) and INBOX_BILL_TYPE_RE.search(purpose_text))
    )
    is_bank_purpose = bool(
        primary_purpose_signal and bank_event_context
        and (INBOX_FINANCIAL_ACTION_CONTEXT_RE.search(purpose_text) or bank_name_context)
    )
    is_transaction_purpose = bool(
        primary_purpose_signal
        and (corroborated_operational_content or contextual_transaction_purpose)
    )
    is_account_service_purpose = bool(
        contextual_account_purpose or contextual_support_purpose or account_event_corroborated
    )
    is_academic_purpose = bool(
        academic_contextual_purpose
        or (INBOX_ACADEMIC_SUBJECT_RE.search(purpose_text)
            and (INBOX_ACADEMIC_STATUS_RE.search(purpose_text)
                 or INBOX_ACADEMIC_DETAIL_RE.search(purpose_text)))
    )
    is_work_purpose = bool(contextual_work_purpose or contextual_correspondence)
    is_personal_purpose = bool(personal_exchange or threaded_correspondence)
    is_correspondence_purpose = bool(
        is_academic_purpose or is_work_purpose or is_personal_purpose
        or informational_correspondence
    )
    authentication_resolved = bool(
        auth_complete and dmarc_header_from_aligned
        and _all_passing_dmarc_header_from_domains_align(headers or {}, sender_domain)
        and not auth_failure and not auth_mismatch
    )
    # Purpose cues are extracted above from subject/body context with URLs
    # excluded. They support the ordinary Primary path but never establish
    # sender authenticity or override confirmed threat evidence.
    explicit_unrequested = bool(
        INBOX_EXPLICIT_UNSOLICITED_RE.search(text)
        or re.search(r"\badded\s+without\s+(?:permission|consent)\b", text, re.I)
        or evidence.get("unsolicited_intent") is True
    )
    bulk_context_evidence = bool(
        p2_bulk
        or precedence_bulk
        or distribution_backed_newsletter
        or (recognized_campaign_header and footer_signal)
        or (normalized_headers.get("list-id") and recognized_campaign_header)
    )
    promotional_action_evidence = bool(
        (offer_signal and cta_signal)
        or (independent_promotional_content and cta_signal)
    )
    poc2_spam_support = bool(
        p2_spam_claim
        or evidence.get("bulk_distribution") is True
        or (evidence.get("promotional_offer") is True
            and evidence.get("call_to_action") is True)
    )
    explicitly_subscribed_campaign = bool(re.search(
        r"\b(?:you\s+(?:have\s+)?subscribed|you\s+are\s+subscribed|"
        r"as\s+a\s+subscriber|newsletter\s+subscribers?\s+(?:can|receive|get)|"
        r"you\s+opted\s+in|you\s+signed\s+up|you\s+joined\s+(?:our|the|this)\s+"
        r"(?:email\s+|mailing\s+|updates?\s+|newsletter\s+)?list)\b",
        purpose_text, re.I,
    ))
    recipient_subscription_status = str(
        evidence.get("recipient_subscription_status") or "unknown"
    ).casefold()
    verified_brand_sender = evidence.get("verified_brand_sender") is True
    trusted_subscribed_promotion = bool(
        p2_rule_code == "SUBSCRIBED_PROMOTION"
        or (recipient_subscription_status == "subscribed" and verified_brand_sender)
    )
    newsletter_or_campaign_purpose = bool(
        (independent_promotional_content or multi_cue_marketing or newsletter_content)
        and (
            recognized_campaign_header or footer_signal or newsletter_content
            or explicitly_subscribed_campaign
        )
        and not (is_bank_purpose or is_transaction_purpose or is_account_service_purpose)
    )
    identity_consistent = bool(
        sender_domain and _valid_domain(sender_domain)
        and not sender_identity_warning and not sender_indicators and not brand_spoof
        and not auth_failure and not auth_mismatch
    )
    authenticated_sender = bool(identity_consistent and authentication_resolved)
    consent_supported_promotion = bool(
        trusted_subscribed_promotion
        or (explicitly_subscribed_campaign and authenticated_sender)
    )
    financial_purpose = bool(is_bank_purpose)
    # General account verification (for example, "verify your identity") is
    # useful authentication context, but it is not proof that an OTP was sent.
    ordinary_otp = _is_ordinary_otp_delivery(subject, body)
    confirmed_poc2_deceptive_spam = bool(
        p2_final == "spam"
        and p2.get("rule_applied") is True
        and str(p2.get("rule_code") or "").upper() == "DECEPTIVE_PRIZE_REWARD_CLAIM"
    )

    corroborated_legitimate_campaign = bool(
        recognized_campaign_header
        and footer_signal
        and independent_promotional_content
        and corroborating_campaign_context
    )
    legitimate_promotional_content = bool(
        independent_promotional_content or newsletter_or_campaign_purpose
    )
    legitimate_promotional_purpose = bool(
        legitimate_promotional_content
        and (
            corroborated_legitimate_campaign
            or consent_supported_promotion
        )
    )
    p2_promotional_review_evidence = bool(
        (p2_rule_code == "PROMOTIONAL_UNCERTAIN"
         and evidence.get("promotional_offer") is True)
        or (p2_rule_code == "SPAM_EVIDENCE_INSUFFICIENT"
            and p2_raw == "spam"
            and (evidence.get("promotional_offer") is True
                 or evidence.get("call_to_action") is True))
        or (p2_final == "review"
            and evidence.get("promotional_offer") is True
            and (evidence.get("call_to_action") is True
                 or evidence.get("bulk_distribution") is True
                 or p2_raw == "spam"))
    )
    promotional_risk_corroborated = bool(
        explicit_unrequested
        or evidence.get("recipient_reported_unwanted") is True
        or auth_failure
        or auth_mismatch
        or sender_identity_warning
        or "POC3_R3" in rule_ids
        or (destination_domain_difference and blocking_url_indicators)
        or blocking_url_indicators
        or "POC3_PRIZE_IDENTITY_REVIEW" in rule_ids
    )

    legitimate_registration_reminder = _poc3_legitimate_registration_purpose(
        purpose_text, authenticated_sender,
    )
    legitimate_service_announcement = bool(
        product_announcement
        and (authenticated_sender or corroborated_legitimate_campaign)
    )
    legitimate_subscription_notice = bool(
        re.search(r"\b(?:subscription|membership|service\s+plan)\b", purpose_text, re.I)
        and re.search(r"\b(?:renewed|renewal|billing|payment|active|expires?|updated|cancelled)\b",
                      purpose_text, re.I)
        and (authenticated_sender or INBOX_EVENT_CONTEXT_RE.search(purpose_text)
             or INBOX_BILL_DETAIL_RE.search(purpose_text))
    )
    legitimate_service_purpose = bool(
        legitimate_service_announcement
        or legitimate_registration_reminder
        or legitimate_subscription_notice
    )
    legitimate_transaction_purpose = bool(
        is_bank_purpose or is_transaction_purpose or contextual_transaction_purpose
    )
    structured_order_confirmation = bool(re.search(
        r"\border\s+(?:(?:number|no\.?|#)\s*)?[A-Z0-9-]{4,}\s+"
        r"(?:(?:is|was)\s+)?confirmed\b",
        purpose_text, re.I,
    ))
    legitimate_service_event = bool(
        is_bank_purpose or is_transaction_purpose or is_account_service_purpose
        or is_academic_purpose or is_work_purpose or is_personal_purpose
        or ordinary_otp or legitimate_service_purpose
        or legitimate_transaction_purpose or structured_order_confirmation
    )
    confirmed_unsolicited_bulk_advertising = bool(
        explicit_unrequested
        and bulk_context_evidence
        and promotional_action_evidence
        and poc2_spam_support
        and not legitimate_service_event
        and not explicitly_subscribed_campaign
    )
    existing_purpose_established = bool(
        is_bank_purpose or is_transaction_purpose or is_account_service_purpose
        or is_academic_purpose or is_work_purpose or is_personal_purpose
        or newsletter_or_campaign_purpose or primary_purpose_signal
        or contextual_primary_purpose or corroborated_correspondence
        or structured_order_confirmation
    )
    purpose_established = bool(
        existing_purpose_established or legitimate_transaction_purpose
        or legitimate_service_purpose or legitimate_promotional_purpose
    )
    # Authenticated, purpose-corroborated transactional/service/campaign mail
    # can safely use a third-party HTTPS destination when R2 is the only weak
    # indicator. Do not grant this clearance to public-webmail R3 cases,
    # sender/authentication conflicts, credential requests, or strong rules.
    authenticated_purpose_resolves_weak_signals = bool(
        auth_complete
        and (purpose_established or trusted_subscribed_promotion)
        and p2_final in {"non-spam", "ham", "legitimate", "review"}
        and not p2_spam_claim
        and not p2_raw_spam
        and not auth_failure
        and not auth_mismatch
        and not sender_identity_warning
        and not brand_spoof
        and not sender_signal
        and not blocking_url_indicators
        and not credential_request
        and not otp_phishing
        and not non_alignment_rules
        and not sender_role_conflict
        and not (destination_signal and p3_prediction == "phishing")
    )
    corroborated_weak_security_concern = bool(
        corroborated_weak_security_candidate
        and not authenticated_purpose_resolves_weak_signals
    )
    # These two narrowly scoped paths can add Review only when the existing
    # POC3 model already predicts phishing. They do not alter evidence rules,
    # thresholds, or the confirmed-phishing decision above.
    contextual_sensitive_request_review = bool(
        p3_prediction == "phishing"
        and _has_contextual_affirmative_sensitive_information_request(text)
    )
    coercive_account_action_review = bool(
        p3_prediction == "phishing"
        and (
            _has_coercive_account_consequence_tied_to_action(text)
            or _has_contextual_coercive_account_action(text)
        )
    )
    unresolved_consent_promotion = bool(
        p2_final == "review"
        and p2_rule_code == "PROMOTIONAL_UNCERTAIN"
        and evidence.get("promotional_offer") is True
        and evidence.get("call_to_action") is True
        and recipient_subscription_status == "unknown"
        and not trusted_subscribed_promotion
        and not legitimate_promotional_purpose
        and not legitimate_service_event
        and not legitimate_transaction_purpose
        and not primary_purpose_signal
        and not contextual_primary_purpose
        and not corroborated_operational_content
        and not INBOX_OPERATIONAL_RE.search(purpose_text)
        and not structured_order_confirmation
        and not existing_purpose_established
    )

    # One ordered chain makes every final folder decision. A generic model
    # warning, missing authentication, sender uncertainty, URL indicator, or
    # unclear purpose does not independently create Review.
    if poc3_confirmed_high_risk or confirmed_phishing or otp_phishing:
        return {
            "classification": "Phishing",
            "classification_rule_id": "ROUTE_CONFIRMED_PHISHING",
            "routing_reason_code": "ROUTE_CONFIRMED_PHISHING",
            "explanation": "Corroborated evidence establishes a confirmed phishing or malicious attempt.",
            "routing_explanation": "Corroborated evidence establishes a confirmed phishing or malicious attempt.",
        }
    elif _poc3_deceptive_financial_solicitation(text):
        return {
            "classification": "Phishing",
            "classification_rule_id": "ROUTE_CONFIRMED_FINANCIAL_DECEPTION",
            "routing_reason_code": "ROUTE_CONFIRMED_FINANCIAL_DECEPTION",
            "explanation": (
                "The message combines a recipient-directed financial action with an explicit false beneficiary or identity role, "
                "or an explicit illicit-funds context; routine transaction notices are excluded."
            ),
            "routing_explanation": (
                "The message combines a recipient-directed financial action with an explicit false beneficiary or identity role, "
                "or an explicit illicit-funds context; routine transaction notices are excluded."
            ),
        }
    elif "POC3_SUSPECTED_PRIZE_PHISHING" in rule_ids:
        return {
            "classification": "Review",
            "classification_rule_id": "ROUTE_SUSPECTED_PRIZE_PHISHING",
            "routing_reason_code": "ROUTE_SUSPECTED_PRIZE_PHISHING",
            "explanation": "An unexpected prize claim combines required identity verification, a prize-associated action link, and inconsistent sender or organizer evidence; review is needed, but phishing is not confirmed.",
            "routing_explanation": "An unexpected prize claim combines required identity verification, a prize-associated action link, and inconsistent sender or organizer evidence; review is needed, but phishing is not confirmed.",
        }
    elif confirmed_poc2_deceptive_spam:
        return {
            "classification": "Spam",
            "classification_rule_id": "CLASSIFY_CONFIRMED_POC2_DECEPTIVE_SPAM",
            "routing_reason_code": "CLASSIFY_CONFIRMED_POC2_DECEPTIVE_SPAM",
            "explanation": "The existing POC2 deceptive prize/reward rule is explicitly applied; an OTP or authentication-purpose exception cannot override it.",
            "routing_explanation": "The existing POC2 deceptive prize/reward rule is explicitly applied; an OTP or authentication-purpose exception cannot override it.",
        }
    elif authentication_verification_message and otp_additional_sensitive_request:
        return {
            "classification": "Review",
            "classification_rule_id": "ROUTE_OTP_ADDITIONAL_SENSITIVE_INFORMATION",
            "routing_reason_code": "ROUTE_OTP_ADDITIONAL_SENSITIVE_INFORMATION",
            "explanation": "A genuine verification workflow affirmatively requests additional sensitive information.",
            "routing_explanation": "A genuine verification workflow affirmatively requests additional sensitive information.",
        }
    elif confirmed_unsolicited_bulk_advertising:
        return {
            "classification": "Spam",
            "classification_rule_id": "CLASSIFY_CONTEXTUAL_UNSOLICITED_BULK_SPAM",
            "routing_reason_code": "CLASSIFY_CONTEXTUAL_UNSOLICITED_BULK_SPAM",
            "explanation": "Unwanted commercial solicitation is corroborated by bulk-distribution and POC2 evidence.",
            "routing_explanation": "Unwanted commercial solicitation is corroborated by bulk-distribution and POC2 evidence.",
        }
    elif "POC3_PRIZE_IDENTITY_REVIEW" in rule_ids:
        return {
            "classification": "Review",
            "classification_rule_id": "ROUTE_PRIZE_IDENTITY_REVIEW",
            "routing_reason_code": "ROUTE_PRIZE_IDENTITY_REVIEW",
            "explanation": "A prize claim requests sensitive information or requires identity verification, but available evidence does not independently confirm phishing.",
            "routing_explanation": "A prize claim requests sensitive information or requires identity verification, but available evidence does not independently confirm phishing.",
        }
    elif (p2_final == "review" and p2_promotional_review_evidence
          and legitimate_promotional_content
          and (promotional_risk_corroborated or unresolved_consent_promotion)
          and not legitimate_service_event
          and not legitimate_promotional_purpose):
        return {
            "classification": "Review",
            "classification_rule_id": "ROUTE_POC2_PROMOTIONAL_UNCERTAINTY",
            "routing_reason_code": "ROUTE_POC2_PROMOTIONAL_UNCERTAINTY",
            "explanation": "POC2 found contextual promotional content but recipient consent or sender authorization remains unresolved; manual review is retained.",
            "routing_explanation": "POC2 found contextual promotional content but recipient consent or sender authorization remains unresolved; manual review is retained.",
        }
    elif corroborated_weak_security_concern:
        return {
            "classification": "Review",
            "classification_rule_id": "ROUTE_CORROBORATED_WEAK_POC3_SECURITY_EVIDENCE",
            "routing_reason_code": "ROUTE_CORROBORATED_WEAK_POC3_SECURITY_EVIDENCE",
            "explanation": (
                "Independent action-link, sender, authentication, or model signals "
                "raise a security concern that needs review, but do not by themselves confirm phishing."
            ),
            "routing_explanation": (
                "Independent action-link, sender, authentication, or model signals "
                "raise a security concern that needs review, but do not by themselves confirm phishing."
            ),
        }
    elif contextual_sensitive_request_review:
        return {
            "classification": "Review",
            "classification_rule_id": "ROUTE_POC3_CONTEXTUAL_SENSITIVE_REQUEST_REVIEW",
            "routing_reason_code": "ROUTE_POC3_CONTEXTUAL_SENSITIVE_REQUEST_REVIEW",
            "explanation": (
                "POC3 predicts phishing and the message contains an affirmative, "
                "contextually connected request for sensitive information; manual review is needed."
            ),
            "routing_explanation": (
                "POC3 predicts phishing and the message contains an affirmative, "
                "contextually connected request for sensitive information; manual review is needed."
            ),
        }
    elif coercive_account_action_review:
        return {
            "classification": "Review",
            "classification_rule_id": "ROUTE_POC3_COERCIVE_ACCOUNT_ACTION_REVIEW",
            "routing_reason_code": "ROUTE_POC3_COERCIVE_ACCOUNT_ACTION_REVIEW",
            "explanation": (
                "POC3 predicts phishing and the message ties an account restriction "
                "or loss consequence to a recipient-directed action; manual review is needed."
            ),
            "routing_explanation": (
                "POC3 predicts phishing and the message ties an account restriction "
                "or loss consequence to a recipient-directed action; manual review is needed."
            ),
        }
    elif (
        p3_prediction == "phishing"
        and _poc3_unresolved_financial_action_review(text)
    ):
        return {
            "classification": "Review",
            "classification_rule_id": "ROUTE_POC3_UNRESOLVED_FINANCIAL_ACTION_REVIEW",
            "routing_reason_code": "ROUTE_POC3_UNRESOLVED_FINANCIAL_ACTION_REVIEW",
            "explanation": (
                "A phishing prediction coincides with an unresolved recipient-directed financial action; "
                "review is needed, but confirmation evidence is insufficient."
            ),
            "routing_explanation": (
                "A phishing prediction coincides with an unresolved recipient-directed financial action; "
                "review is needed, but confirmation evidence is insufficient."
            ),
        }
    elif ordinary_otp:
        return {
            "classification": "Safe",
            "classification_rule_id": "CLASSIFY_PRIMARY_ORDINARY_OTP",
            "routing_reason_code": "CLASSIFY_PRIMARY_ORDINARY_OTP",
            "explanation": "An ordinary verification workflow does not request additional sensitive information.",
            "routing_explanation": "An ordinary verification workflow does not request additional sensitive information.",
        }
    elif financial_purpose:
        return {
            "classification": "Safe",
            "classification_rule_id": "CLASSIFY_PRIMARY_FINANCIAL_CONTEXT",
            "routing_reason_code": "CLASSIFY_PRIMARY_FINANCIAL_CONTEXT",
            "explanation": "Financial purpose is supported by message context; no confirmed phishing or Spam condition applies.",
            "routing_explanation": "Financial purpose is supported by message context; no confirmed phishing or Spam condition applies.",
        }
    elif legitimate_transaction_purpose:
        return {
            "classification": "Safe",
            "classification_rule_id": "CLASSIFY_PRIMARY_CONTEXTUAL_PURPOSE",
            "routing_reason_code": "CLASSIFY_PRIMARY_CONTEXTUAL_PURPOSE",
            "explanation": "Transaction purpose is supported by an event and independent transaction detail.",
            "routing_explanation": "Transaction purpose is supported by an event and independent transaction detail.",
        }
    elif legitimate_promotional_purpose:
        promotional_reason = (
            "CLASSIFY_PRIMARY_CORROBORATED_CAMPAIGN"
            if newsletter_or_campaign_purpose
            else "CLASSIFY_PRIMARY_LEGITIMATE_PROMOTION"
        )
        return {
            "classification": "Safe",
            "classification_rule_id": promotional_reason,
            "routing_reason_code": promotional_reason,
            "explanation": "Promotional content is supported by sender authentication, campaign structure, or affirmative subscription evidence.",
            "routing_explanation": "Promotional content is supported by sender authentication, campaign structure, or affirmative subscription evidence.",
        }
    elif legitimate_service_purpose and not existing_purpose_established:
        return {
            "classification": "Safe",
            "classification_rule_id": "CLASSIFY_PRIMARY_LEGITIMATE_SERVICE",
            "routing_reason_code": "CLASSIFY_PRIMARY_LEGITIMATE_SERVICE",
            "explanation": "A service, registration, or subscription event is supported by contextual details.",
            "routing_explanation": "A service, registration, or subscription event is supported by contextual details.",
        }
    elif purpose_established:
        return {
            "classification": "Safe",
            "classification_rule_id": "CLASSIFY_PRIMARY_CONTEXTUAL_PURPOSE",
            "routing_reason_code": "CLASSIFY_PRIMARY_CONTEXTUAL_PURPOSE",
            "explanation": "Context indicates an ordinary legitimate purpose and no higher-priority confirmed threat applies.",
            "routing_explanation": "Context indicates an ordinary legitimate purpose and no higher-priority confirmed threat applies.",
        }
    else:
        return {
            "classification": "Safe",
            "classification_rule_id": "CLASSIFY_PRIMARY_DEFAULT",
            "routing_reason_code": "CLASSIFY_PRIMARY_DEFAULT",
            "explanation": "No confirmed phishing, sensitive-information OTP request, or corroborated unsolicited bulk advertising was established.",
            "routing_explanation": "No confirmed phishing, sensitive-information OTP request, or corroborated unsolicited bulk advertising was established.",
        }

CLASSIFICATION_TO_INBOX_TAB = {
    "Safe": "Primary",
    "Spam": "Spam",
    "Phishing": "Phishing",
    "Review": "Review",
}


def assign_inbox_tab(*, poc2_result, poc3_result, subject="", body="", headers=None, security_context=None):
    """Compatibility adapter; classify_email remains the final authority."""
    result = classify_email({
        "poc2_result": poc2_result,
        "poc3_result": poc3_result,
        "subject": subject,
        "body": body,
        "headers": headers,
        "security_context": security_context,
    })
    if isinstance(security_context, dict):
        security_context["routing_reason_code"] = result["routing_reason_code"]
        security_context["routing_explanation"] = result["routing_explanation"]
    return CLASSIFICATION_TO_INBOX_TAB.get(result["classification"])

def analyze_email(
    payload: dict,
    *,
    verified_recipient_feedback: VerifiedRecipientFeedback | None = None,
) -> dict:
    sender = str(payload.get("sender") or "")[:500]
    display_name = str(payload.get("display_name") or parseaddr(sender)[0])[:200]
    reply_to = str(payload.get("reply_to") or "")[:500]
    subject = str(payload.get("subject") or "")[:1000]
    body = str(payload.get("body") or "")[:250_000]
    receiver = str(payload.get("receiver") or payload.get("to") or "")[:500]
    html = str(payload.get("html_body") or "")[:250_000]
    plain_from_html = _html_visible_text(html)
    visible_body = body + "\n" + plain_from_html
    sender_domain = _domain(sender)
    reply_domain = _domain(reply_to)
    headers = payload.get("headers") if isinstance(payload.get("headers"), dict) else {}
    feedback_email_id = payload.get("email_id")
    if isinstance(feedback_email_id, bool):
        feedback_email_id = None
    try:
        feedback_email_id = int(feedback_email_id)
    except (TypeError, ValueError):
        feedback_email_id = None
    recipient_feedback_is_verified = bool(
        isinstance(verified_recipient_feedback, VerifiedRecipientFeedback)
        and feedback_email_id is not None
        and type(verified_recipient_feedback.email_id) is int
        and verified_recipient_feedback.email_id == feedback_email_id
        and type(verified_recipient_feedback.user_id) is int
        and verified_recipient_feedback.user_id > 0
        and verified_recipient_feedback.recipient_reported_unwanted is True
        and verified_recipient_feedback.message_fingerprint == message_fingerprint(
            payload.get("sender"), payload.get("subject"), payload.get("body")
        )
    )

    # Stage 1: POC2 Spam detection. Later POC3 and routing decisions retain
    # their current evidence and priority; POC4 runs only after final routing.
    poc2_body = body if body.strip() else plain_from_html
    try:
        spam_ml = predict_poc2_email(
            subject=subject, body=poc2_body, sender=sender, receiver=receiver,
            headers=headers,
            distribution_evidence=None,
            verified_recipient_reported_unwanted=recipient_feedback_is_verified,
            verified_recipient_subscription_status=(
                verified_recipient_feedback.subscription_status
                if recipient_feedback_is_verified else "unknown"
            ),
        )
        spam_error = None
        spam_model_status = "loaded"
    except (POC2ModelError, ValueError) as exc:
        spam_ml = unavailable_poc2_result()
        spam_error = f"{type(exc).__name__}: {exc}"
        spam_model_status = "unavailable"

    attachment_input = payload.get("attachments") if isinstance(payload.get("attachments"), list) else []
    attachments = []
    attachment_points = 0
    for attachment in attachment_input[:100]:
        name = str(attachment.get("filename") or "")[:255] if isinstance(attachment, dict) else str(attachment)[:255]
        suffixes = Path(name.casefold()).suffixes
        risky = any(s in RISKY_EXTENSIONS for s in suffixes)
        if risky:
            attachment_points += 35
        attachments.append({"filename": name, "size": attachment.get("size") if isinstance(attachment, dict) else None,
                            "content_type": attachment.get("content_type") if isinstance(attachment, dict) else None,
                            "status": "suspicious extension" if risky else "metadata only"})

    url_items = _extract_urls(visible_body, html)
    urls, url_reasons, url_points = [], [], 0
    for item in url_items[:100]:
        report, reasons, points = _inspect_url(item)
        report["clickable"] = bool(item.get("clickable"))
        urls.append(report)
        url_reasons.extend(reasons)
        url_points += points

    sender_reasons: list[str] = []
    sender_points = 0
    if sender_domain and not _valid_domain(sender_domain):
        sender_reasons.append("Sender domain has invalid syntax")
        sender_points += 20
    elif not sender_domain:
        sender_reasons.append("Sender address is unavailable or could not be parsed")
    if reply_domain and sender_domain and _base_domain(reply_domain) != _base_domain(sender_domain):
        sender_reasons.append("Reply-To domain differs from the From domain")
        sender_points += 25
    # A brand word in the subject may simply describe the message topic. Only
    # a sender display-name claim creates this identity-warning candidate;
    # Phishing still requires independent deception evidence below.
    identity_text = display_name.casefold()
    for brand, domains in BRAND_DOMAINS.items():
        if re.search(rf"\b{re.escape(brand)}\b", identity_text) and sender_domain and not any(
            sender_domain == d or sender_domain.endswith("." + d) for d in domains
        ):
            sender_reasons.append(f"Message claims {brand} identity but sender domain is {sender_domain}")
            sender_points += 20
            break
    if sender_domain and (sender_domain.startswith("xn--") or ".xn--" in sender_domain):
        sender_reasons.append("Sender domain uses IDN/Punycode encoding")
        sender_points += 12

    # Treat credential requests as strong evidence only when paired with
    # coercive pressure; isolated words like â€œurgentâ€ do not raise risk.
    lower_content = (subject + " " + visible_body).casefold()
    credential_request = _has_credential_disclosure_request(lower_content)
    coercive_context = re.search(
        r"\b(?:suspend|suspended|close|closed|restrict|restricted|terminate|within \d+ hours|immediately|failure to act)\b",
        lower_content,
    )
    context_reasons = []
    context_points = 0
    if credential_request and coercive_context:
        context_reasons.append("Message requests sensitive credentials under account or time pressure")
        context_points = 25

    auth = _authentication(headers, sender_domain)
    sender_role_evidence = _sender_role_signal(sender, auth, headers, sender_domain)
    auth_reasons = []
    auth_points = 0
    for method in ("spf", "dkim", "dmarc"):
        if auth[method] in {"fail", "softfail", "permerror"}:
            auth_reasons.append(f"{method.upper()} authentication reports {auth[method]}")
            auth_points += 10 if method != "dmarc" else 15
    if auth["alignment"] == "mismatch":
        auth_reasons.append("Authentication domain does not align with the visible sender domain")
        auth_points += 12

    clickable_urls = [item for item in urls if item.get("clickable")]
    destination_domains = [str(item.get("domain") or "") for item in clickable_urls]
    all_destinations_align = bool(destination_domains) and all(
        _same_organization(domain, _organization_domain(sender_domain))
        for domain in destination_domains
    )
    if not clickable_urls:
        destinations_align_for_routing = "no_clickable_links"
    else:
        destinations_align_for_routing = all_destinations_align
    strict_auth_aligned = _strict_authentication_alignment(headers, sender_domain)
    poc3_rules = _poc3_evidence_rules(
        subject=subject, body=visible_body, sender=sender, sender_domain=sender_domain,
        urls=urls, auth=auth, headers=headers,
        strict_auth_aligned=strict_auth_aligned,
        all_destinations_align=all_destinations_align,
        display_name=display_name,
    )
    poc3_rule_ids = {rule["id"] for rule in poc3_rules}
    for rule in poc3_rules:
        if rule["id"] == "POC3_R2":
            url_points += POC3_RULE_RISK_WEIGHTS["POC3_R2"]
        elif rule["id"] == "POC3_R3":
            sender_points += POC3_RULE_RISK_WEIGHTS["POC3_R3"]
        elif rule["id"] in POC3_RULE_RISK_WEIGHTS:
            context_points += POC3_RULE_RISK_WEIGHTS[rule["id"]]

    # Preserve the POC3 feature layout used when the saved vectorizers were
    # trained, while feeding the full text and all extracted destinations.
    sender_name, sender_address = parseaddr(sender)
    domain_feature = re.sub(r"[^a-z0-9]+", "_", sender_domain).strip("_")
    phishing_text = ((subject + " ") * 2 + (sender + " ") * 2 + visible_body + " " +
                     " ".join(url["destination"] for url in urls) + " " +
                     (("senderdomain_" + domain_feature + " ") * 3)).casefold()
    phishing_model, phishing_error = _load_model("phishing_detector_mary.pkl")
    phishing_ml = _model_result(phishing_model, phishing_text, "phishing")
    # Retain transaction-review output as audit evidence. It does not assign
    # the final folder; classify_email is the sole routing authority. Missing
    # authentication data remains unknown and does not select a folder alone.
    raw_auth_headers = "".join(
        f"{str(name)}: {str(value)}\r\n"
        for name, value in headers.items()
        if str(name).casefold().replace("_", "-") == "authentication-results"
    )
    analyzer_points = url_points + sender_points + auth_points + attachment_points + context_points
    transaction_review = assess_transaction_review(
        subject=subject,
        body=visible_body,
        sender=sender,
        decision_score=float(phishing_ml["decision_score"] or 0.0),
        threshold=float((phishing_model or {}).get("decision_threshold", 0.0)),
        raw_email=raw_auth_headers.encode("utf-8") if raw_auth_headers else None,
        analyzer_score=float(analyzer_points),
        analyzer_level="high" if analyzer_points >= 65 else "low",
    )
    reasons = list(dict.fromkeys(sender_reasons + url_reasons + auth_reasons + context_reasons))
    reasons.extend(f'[{rule["id"]}] {rule["reason"]}' for rule in poc3_rules)
    if spam_ml.get("rule_applied") and spam_ml.get("rule_code"):
        reasons.append(
            f'[POC2_{spam_ml["rule_code"]}] {spam_ml.get("rule_reason") or "Evidence-based POC2 rule applied."}'
        )
    risk_score = min(100, sender_points + min(url_points, 45) + auth_points + min(attachment_points, 40) + context_points)
    if phishing_ml["prediction"] == "phishing":
        model_risk_points = POC3_MODEL_PHISHING_RISK
        if "POC3_R1" in poc3_rule_ids:
            # Authentication/alignment is a limited dampener, never a verdict.
            model_risk_points = max(0, POC3_MODEL_PHISHING_RISK - POC3_AUTH_RISK_DAMPENER)
        risk_score = min(100, risk_score + model_risk_points)
        reasons.append("Existing phishing ML model predicts phishing")
    if spam_ml["prediction"] == "spam":
        risk_score = min(100, risk_score + 15)
        reasons.append("Existing spam ML model predicts spam")
    elif spam_ml["prediction"] == "review":
        risk_score = min(100, risk_score + 10)
        reasons.append("Spam ML score is within the existing review band; spam status is uncertain")

    confirmed_malicious = any("known malicious" in reason.casefold() for reason in reasons)
    affirmative_credential_request = _has_affirmative_credential_disclosure_request(lower_content)
    confirmed_phishing_evidence = bool(
        confirmed_malicious
        or poc3_rule_ids.intersection({
            "POC3_R5", "POC3_PRIZE_SCAM",
            "POC3_FAKE_SECURITY_ALERT", "POC3_BRAND_IMPERSONATION",
        })
        or "POC3_OTP_HARVESTING" in poc3_rule_ids
        or ("POC3_R4" in poc3_rule_ids and affirmative_credential_request and not (
            _has_affirmative_otp_disclosure_request(lower_content)
            and not _has_affirmative_additional_sensitive_information_request(lower_content)
        ))
    )
    transaction_review_applied = bool(
        phishing_ml["prediction"] == "phishing" and transaction_review["review"]
    )
    if transaction_review_applied:
        reasons.append(transaction_review["reason"])

    # Combined workflow only: retain each component's own result and expose a
    # promotional safe outcome only when all requested evidence agrees.
    poc2_prediction = spam_ml.get("final_prediction", spam_ml.get("prediction"))
    valid_unsubscribe = _valid_list_unsubscribe(headers)
    poc2_r5_applied = bool(
        poc2_prediction == "review"
        and phishing_ml["prediction"] == "legitimate"
        and auth.get("dkim") == "pass"
        and _strict_dkim_alignment(headers, sender_domain)
        and valid_unsubscribe
        and risk_score < POC2_R5_MAX_RISK_SCORE
        and not ({"POC3_R3", "POC3_R4"} & poc3_rule_ids)
        and not credential_request
        and not coercive_context
        and attachment_points == 0
    )
    combined_workflow = {
        "decision": None,
        "rule_applied": poc2_r5_applied,
        "rule_id": "POC2_R5" if poc2_r5_applied else None,
        "reason": (
            "POC2 is uncertain, POC3 predicts legitimate, DKIM passes, a syntactically valid List-Unsubscribe URI is present, and no elevated independent risk was found."
            if poc2_r5_applied else ""
        ),
    }
    risk_level = "low" if risk_score < 25 else "medium" if risk_score < 60 else "high" if risk_score < 85 else "critical"
    routing_context = {
            "poc3_rules": poc3_rules,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "security_risk_points": analyzer_points,
            "authentication": auth,
            "sender_domain": sender_domain,
            "sender_address": parseaddr(sender)[1],
            "sender_role_evidence": sender_role_evidence,
            "sender_indicators": sender_reasons,
            "sender_domain_syntax": "valid" if _valid_domain(sender_domain) else "invalid_or_missing",
            "strict_authentication_alignment": strict_auth_aligned,
            "all_destinations_align": destinations_align_for_routing,
            "urls": urls,
            "attachment_count": len(attachments),
            "attachment_security_warning": attachment_points > 0,
            "credential_request": credential_request,
            "credential_request_affirmative": _has_affirmative_credential_disclosure_request(lower_content),
            "confirmed_credential_harvesting": bool(
                "POC3_R4" in poc3_rule_ids
                and affirmative_credential_request
                and (
                    not (
                        _has_affirmative_otp_disclosure_request(lower_content)
                        and not _has_affirmative_additional_sensitive_information_request(lower_content)
                    )
                    or _otp_phishing_evidence(lower_content, urls)
                )
            ),
            "confirmed_phishing_evidence": confirmed_phishing_evidence,
            "transaction_review_applied": transaction_review_applied,
            "preliminary_classification": None,
        }
    classification_result = classify_email({
        "poc2_result": spam_ml,
        "poc3_result": phishing_ml,
        "subject": subject,
        "body": visible_body,
        "headers": headers,
        "security_context": routing_context,
    })
    classification = classification_result["classification"]
    combined_workflow["decision"] = classification

    # Stage 4: POC4 is categorization only and sees only Safe/eligible mail.
    # Choose one body representation so plain text plus its HTML mirror is not
    # double weighted. Security folders keep an explicit skipped status.
    if classification == "Safe":
        category_body = choose_poc4_body(body, plain_from_html)
        category_result = _category_result(subject, category_body)
        if category_result.get("status") == "model prediction" or category_result.get("categories"):
            category_result["categories"] = normalize_poc4_categories(
                category_result.get("categories", []), subject, category_body
            )
        else:
            category_result["categories"] = []
    else:
        category_result = {
            "categories": [],
            "status": "skipped_security_classification",
            "error": None,
        }

    inbox_tab = CLASSIFICATION_TO_INBOX_TAB.get(classification)
    routing_context["routing_reason_code"] = classification_result["routing_reason_code"]
    routing_context["routing_explanation"] = classification_result["routing_explanation"]
    if not reasons:
        reasons.append("No configured local indicator raised risk; external reputation was not checked")

    return {
        "classification": classification,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "ml": {"phishing": phishing_ml, "spam": spam_ml,
               "model_status": {"phishing": "loaded" if phishing_model else "unavailable",
                                "spam": spam_model_status,
                                "categorization": category_result["status"]}},
        "inbox_tab": inbox_tab,
        "classification_rule_id": classification_result["classification_rule_id"],
        "classification_explanation": classification_result["explanation"],
        "routing_reason_code": routing_context.get("routing_reason_code"),
        "routing_explanation": routing_context.get("routing_explanation"),
        "sender_role_evidence": sender_role_evidence,
        "poc2_security": {
            "model_prediction": spam_ml.get("original_ml_prediction", spam_ml.get("raw_prediction", spam_ml.get("prediction"))),
            "final_prediction": poc2_prediction,
            "rule_applied": bool(spam_ml.get("rule_applied")),
            "rule_code": spam_ml.get("rule_code"),
            "rule_reason": spam_ml.get("rule_reason"),
        },
        "poc3_rules": poc3_rules,
        "combined_workflow": combined_workflow,
        "categories": category_result["categories"],
        "sender": {"display_name": display_name, "address": parseaddr(sender)[1], "domain": sender_domain or None,
                   "domain_syntax": "valid" if _valid_domain(sender_domain) else "invalid_or_missing",
                   "reply_to_domain": reply_domain or None, "indicators": sender_reasons},
        "urls": urls,
        "authentication": auth,
        "poc3_security": {
            # Keep the standalone Maryam model result separate from the
            # combined POC2 + POC3 inbox-routing decision.
            "model_prediction": phishing_ml["prediction"],
            "model_final_decision": phishing_ml["prediction"].title(),
            "final_decision": classification,
            "combined_classification": classification,
            "inbox_tab": inbox_tab,
            "classification_rule_id": classification_result["classification_rule_id"],
            "classification_explanation": classification_result["explanation"],
            "transaction_review_applied": transaction_review_applied,
            "transaction_review_reason": transaction_review["reason"],
            "authentication_evidence": transaction_review["authentication"],
        },
        "attachments": attachments,
        "indicators": reasons,
        "recommended_action": "Review the message carefully; the original POC3 phishing warning remains visible." if classification == "Review"
                             else "This message was classified as Safe using combined evidence; review the content if it was unexpected." if poc2_r5_applied
                             else "Do not open links or attachments; verify through a known official channel." if classification in {"Suspicious", "Phishing", "Malicious"}
                             else "Treat as spam if unwanted; do not reply to unexpected messages." if classification == "Spam"
                             else "Review the sender and message context before acting.",
        "limits": ["URLs are not fetched, reputation is unverified, and redirects are not followed.",
                   "Missing authentication data is unknown, not a failure.",
                   "LinearSVC decision scores are uncalibrated margins, not probabilities."],
        "model_errors": {k: v for k, v in {"phishing": phishing_error, "spam": spam_error,
                                             "categorization": category_result.get("error")}.items() if v},
    }


