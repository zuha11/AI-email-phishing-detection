"""POC2 adapter for the frozen expanded Ham/Spam LinearSVC Pipeline.

This module only loads and predicts. It never fits or retrains a model.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
from functools import lru_cache
from email.utils import parseaddr
from pathlib import Path
import re
from typing import Any, Mapping

import joblib

from src.pages.sir_poc_standalone_v2.baseline_common import compose_email


EXPECTED_SHA256 = "cbcf157f32c65a7cbd47f1084bc35b9a235f76a507af9a863aa68c92974de441"
DECISION_THRESHOLD = 0.0
REVIEW_BAND = 0.30
MAX_SUBJECT_CHARS = 1_000
MAX_BODY_CHARS = 250_000
MAX_ADDRESS_CHARS = 500
MODEL_PATH = (
    Path(__file__).resolve().parent
    / "sir_poc_standalone_v2"
    / "poc2_gmail_spam_ham_expansion"
    / "20261110T135403Z"
    / "poc2_expanded_word_char_tfidf_linear_svc.joblib"
)
# Deployment operators may provide a JSON object mapping verified brand names to
# authorized domains, plus comma-separated trusted Authentication-Results
# producers. Both are server-side configuration. This registry is deliberately
# empty by default; email content can never add associations or auth services.
VERIFIED_BRAND_DOMAIN_ENV = "PHISHSENSE_VERIFIED_BRAND_DOMAIN_ASSOCIATIONS"
TRUSTED_AUTH_SERVICE_ENV = "PHISHSENSE_TRUSTED_AUTH_SERVICES"


class POC2ModelError(RuntimeError):
    """The selected POC2 model cannot be safely loaded or used."""


_TRANSACTION_SUBJECT_RE = re.compile(
    r"\b(?:payment\s+(?:successful|completed|received|confirmed)|"
    r"(?:card\s+)?purchase\s+(?:successful|confirmed|completed)|"
    r"(?:account\s+)?(?:debit|credit)\s+(?:transaction\s+)?(?:alert|notification|successful|completed|posted)|"
    r"order\s+(?:(?:is|has\s+been)\s+)?(?:confirmed|placed|shipped)|"
    r"delivery\s+(?:update|confirmed)|"
    r"(?:upi|imps|neft|rtgs)\s+(?:transfer|payment)\s+(?:successful|completed|received|confirmed)|"
    r"transaction\s+(?:successful|completed|confirmed|update|settled)|"
    r"settlement\s+(?:successful|completed|confirmed|processed)|"
    r"receipt\s+(?:for|from)|invoice\s+(?:available|paid))\b", re.IGNORECASE)
_TRANSACTION_BODY_RE = re.compile(
    r"\b(?:payment\s+(?:was\s+)?(?:successful|completed|received|confirmed)|"
    r"we\s+(?:received|processed)\s+your\s+payment|"
    r"(?:account\s+)?(?:was\s+)?(?:debited|credited)(?:\s+with)?|"
    r"(?:debit|credit)\s+transaction\s+(?:was\s+)?(?:successful|completed|posted|received)|"
    r"purchase\s+(?:was\s+)?(?:successful|completed|confirmed)|order\s+(?:was\s+)?(?:confirmed|placed|shipped)|"
    r"order\s+(?:number\s+|no\.?\s*|#\s*|id\s*)?[A-Z0-9-]+\s+(?:(?:is|has)\s+)?(?:confirmed|placed|shipped)|"
    r"(?:shipped|delivered|out\s+for\s+delivery)|"
    r"(?:upi|imps|neft|rtgs)\s+(?:transfer|payment|transaction)\s+(?:was\s+)?(?:successful|completed|received|confirmed)|"
    r"transaction\s+(?:was\s+)?(?:successful|completed|confirmed|settled|processed)|"
    r"settlement\s+(?:was\s+)?(?:successful|completed|confirmed|processed)|"
    r"receipt\s+(?:for|from)|invoice\s+(?:was\s+)?paid)\b", re.IGNORECASE)
_TRANSACTION_DETAIL_RE = re.compile(
    r"\b(?:order|invoice|receipt|transaction|confirmation|reference|tracking)"
    r"\s*(?:number|no\.?|#|id)?\s*[:#-]?\s*[A-Z0-9][A-Z0-9-]{3,}\b"
    r"|\b(?:account|a/c)\s*(?:ending|no\.?|number|#)?\s*[:#-]?\s*(?:x{2,}|\*{2,})?\d{2,}\b"
    r"|(?:[$€£₹]\s?\d|\b(?:USD|EUR|GBP|INR)\s?\d)"
    r"|\b\d{1,3}\s+items?\b"
    r"|\b(?:total|amount)\s*(?:is|of|:|=)\s*(?:[$€£₹]\s?\d|\d)", re.IGNORECASE)
_TRANSACTION_STATUS_RE = re.compile(
    r"\b(?:successful|completed|received|confirmed|paid|placed|shipped|delivered|"
    r"out\s+for\s+delivery|processed)\b", re.IGNORECASE)
_ACCOUNT_SUBJECT_RE = re.compile(
    r"\b(?:new\s+(?:message|match|activity)|(?:someone|a member)\s+(?:viewed|liked)|"
    r"profile\s+(?:viewed|activity)|(?:verification|security|sign[ -]?in|one[ -]?time)\s+code|"
    r"account\s+(?:updated|activity)|password\s+changed|"
    r"(?:a member|someone)\s+(?:expressed|showed)\s+interest|"
    r"(?:new\s+)?interest\s+(?:expressed|shown))\b", re.IGNORECASE)
_ACCOUNT_BODY_RE = re.compile(
    r"\b(?:you\s+have\s+a\s+new\s+(?:message|match)|"
    r"(?:someone|a member)\s+(?:viewed|liked)\s+your\s+profile|"
    r"(?:someone|a member)\s+(?:expressed|showed)\s+interest\s+in\s+your\s+profile|"
    r"(?:someone|a member)\s+(?:has\s+)?expressed\s+interest\s+(?:in|about)\s+you|"
    r"new\s+match\s+for\s+you|profile\s+activity|"
    r"(?:verification|security|sign[ -]?in|one[ -]?time)\s+code\s+(?:is|:)|"
    r"your\s+(?:verification|security|sign[ -]?in)\s+code|"
    r"your\s+account\s+(?:was|has been)\s+updated|"
    r"your\s+password\s+(?:was|has been)\s+changed)\b", re.IGNORECASE)
_VERIFICATION_SUBJECT_RE = re.compile(
    r"\b(?:verify|confirm)\b.{0,60}\b(?:email(?:\s+address)?|account(?:\s+email(?:\s+address)?)?)\b|"
    r"\b(?:email|account)\s+(?:address\s+)?verification\b|"
    r"\bregistration\s+(?:confirmation|complete|completed)\b", re.IGNORECASE)
_VERIFICATION_BODY_RE = re.compile(
    r"\b(?:verify|confirm)\b.{0,60}\b(?:email(?:\s+address)?|account(?:\s+email(?:\s+address)?)?)\b|"
    r"\b(?:complete|finish)\s+(?:your\s+)?(?:account\s+)?registration\b|"
    r"\b(?:verification|confirmation)\s+(?:link|code)\b.{0,80}\b(?:account|email|registration)\b|"
    r"\bemail\s+address\s+(?:has\s+been\s+)?verified\b", re.IGNORECASE)
_PRODUCT_ONBOARDING_SUBJECT_RE = re.compile(
    r"\b(?:welcome\s+to|getting\s+started\s+with|new\s+feature|"
    r"extend\s+.{1,50}\s+experience\s+to\s+mobile|"
    r"take\s+.{1,50}\s+to\s+your\s+(?:phone|mobile|devices?))\b", re.IGNORECASE)
_PRODUCT_ONBOARDING_BODY_RE = re.compile(
    r"\b(?:sync\s+(?:your\s+)?(?:bookmarks|settings|tabs|data)|"
    r"continue\s+(?:browsing|where\s+you\s+left\s+off)\s+across\s+devices|"
    r"use\s+(?:the\s+)?(?:app|feature)\s+on\s+your\s+(?:phone|mobile|devices?)|"
    r"connect\s+your\s+account\s+across\s+devices)\b", re.IGNORECASE)
_CERTIFICATE_SUBJECT_RE = re.compile(
    r"\b(?:your\s+)?(?:course\s+)?certificate\b.{0,40}\b(?:ready|available|issued|here)\b|"
    r"\bcertificate\s+of\s+completion\b", re.IGNORECASE)
_CERTIFICATE_BODY_RE = re.compile(
    r"\b(?:certificate|certification)\b.{0,80}\b(?:ready|available|issued|attached|download)\b|"
    r"\bcompleted\b.{0,80}\b(?:course|program|training)\b.{0,80}\bcertificate\b", re.IGNORECASE)
_CODE_VALUE_RE = re.compile(
    r"\b\d{4,8}\b|\b(?=[A-Z0-9]{6,10}\b)(?=[A-Z0-9]*\d)[A-Z0-9]+\b", re.IGNORECASE)
_PROMO_OFFER_RE = re.compile(
    r"\b(?:special\s+offer|discount|coupon|promo(?:tion)?|sale|"
    r"special\s+pricing|save\s+\d{1,2}%|\d{1,3}%\s+off|"
    r"limited[- ]time(?:\s+(?:shopping|exclusive|special))?\s+(?:offer|deal)|exclusive\s+deal|"
    r"unmissable\s+deal|flash\s+sale|clearance\s+(?:sale|event|prices?)|huge\s+discount|lowest\s+price|special\s+promotion|"
    r"exclusive\s+offer|webinar|workshop|masterclass|conference|summit|"
    r"(?:personal|payday|business|home|student)\s+loan(?:\s+(?:offer|approved|available))?|"
    r"pre[- ]approved\s+(?:loan|credit)|low[- ]interest\s+(?:loan|credit))\b",
    re.IGNORECASE)
_PROMO_VALUE_CONTEXT_RE = re.compile(
    r"\b\d{1,3}\s?%\s+(?:discount|off)\b|"
    r"\b(?:save|saving|savings|up\s+to|flat|extra|additional|enjoy|get)\s+"
    r"(?:\d{1,3}\s?%|(?:₹|rs\.?|inr|usd|\$)\s?[\d,]+)\s*"
    r"(?:off|discount|on|cashback|back)?\b|"
    r"\b(?:buy\s+one\s+get\s+one|buy\s+\d+\s+get\s+\d+|bogo)\b|"
    r"\bfree\s+(?:shipping|delivery|gifts?|products?)\b|"
    r"\b(?:coupon|voucher|promo(?:tion)?\s+code)\b.{0,50}\b(?:use|enter|redeem|save|off|valid|expires?)\b|"
    r"\b(?:limited[- ]time|flash|seasonal|clearance|exclusive)\b.{0,60}"
    r"\b(?:sale|offer|deal|discount|prices?|collection|products?)\b|"
    r"\b(?:offer|deal|sale|discount)\b.{0,60}"
    r"\b(?:products?|items?|orders?|purchases?|collection|store|shop|shipping|delivery)\b",
    re.IGNORECASE,
)
_PROMO_CAMPAIGN_CONTEXT_RE = re.compile(
    r"\b(?:spin\s+(?:the\s+)?wheel|spin[- ]and[- ]win|spin\s+to\s+win|"
    r"lucky\s+draw|sweepstakes|lottery|giveaway|winner|winning|prize|reward|"
    r"voucher|coupon|cashback|free\s+(?:gift|device|phone|product)|"
    r"flash\s+sale|clearance\s+sale|limited[- ]time\s+(?:offer|deal|sale))\b",
    re.IGNORECASE,
)
_PROMO_INFORMATIONAL_NEGATION_RE = re.compile(
    r"\b(?:beware\s+of|avoid|never\s+(?:click|claim|redeem)|"
    r"do\s+not\s+(?:click|claim|redeem)|how\s+to\s+(?:spot|report)|"
    r"warning\s+about|report\s+(?:a|the)\s+scam)\b",
    re.IGNORECASE,
)
_PROMO_SENDER_ROLE_RE = re.compile(
    r"\b(?:offers?|deals?|discounts?|marketing|promotions?|newsletter|sales?)\b",
    re.IGNORECASE,
)
_FREE_ACCESS_OFFER_RE = re.compile(
    r"\b(?:try|start|use|access|explore)\b.{0,70}\b"
    r"(?:for\s+free|free\s+(?:trial|access|plan))\b|"
    r"\bfree\s+(?:trial|access|plan)\b.{0,70}\b"
    r"(?:try|start|use|access|explore)\b",
    re.IGNORECASE,
)
_FREE_ACCESS_SERVICE_CONTEXT_RE = re.compile(
    r"\b(?:app|application|service|software|platform|tool|workspace|"
    r"features?|create|build|design|write|plan|projects?)\b",
    re.IGNORECASE,
)
_EDITORIAL_RECOMMENDATION_RE = re.compile(
    r"\b(?:books?|stories|novels?|authors?|fiction|chapters?)\b",
    re.IGNORECASE,
)
_EDITORIAL_DISCOVERY_ACTION_RE = re.compile(
    r"\b(?:discover|explore|read|start\s+reading|continue\s+reading|"
    r"find\s+your\s+next|browse|check\s+out)\b",
    re.IGNORECASE,
)
_EDITORIAL_CURATION_RE = re.compile(
    r"\b(?:recommended|recommendations|featured|popular|trending|curated|"
    r"picked\s+for\s+you|new\s+releases|what\s+to\s+read)\b",
    re.IGNORECASE,
)
_CONTEXTUAL_REWARD_OFFER_RE = re.compile(
    r"\b(?:giveaway|prize|reward)\b.{0,70}\b(?:win|chance|entry|claim|enter|spin|free)\b|"
    r"\b(?:win|chance\s+to\s+win|enter\s+to\s+win)\b.{0,70}\b(?:giveaway|prize|reward)\b|"
    r"\bspin[- ]the[- ]wheel\b.{0,70}\b(?:win|chance|prize|reward)\b|"
    r"\b(?:spin\s+the\s+wheel|spin\s+and\s+win|spin\s+to\s+win|try\s+your\s+luck)\b.{0,80}\b(?:win|chance|prize|reward|voucher|cash)\b|"
    r"\b(?:you\s+(?:have\s+)?won|congratulations.{0,50}\bwon)\b.{0,70}"
    r"(?:\b(?:cash\s+prize|cash\s+reward|money\s+reward|gift\s+voucher|shopping\s+voucher|free\s+gift|free\s+(?:iphone|smartphone|laptop))\b|"
    r"(?:\u20b9|rs\.?|inr|usd|\$)\s*[\d,]+(?:\.\d{1,2})?)|"
    r"\b(?:today's\s+)?lucky\s+winner\b|"
    r"\b(?:free|complimentary)\s+(?:gifts?|products?|devices?|vouchers?|iphones?|smartphones?|laptops?)\b|"
    r"\b(?:shopping|gift|reward)\s+voucher\b|"
    r"\b(?:special|exclusive)\s+reward\s+(?:is\s+)?(?:ready|waiting|available)\b|"
    r"\b(?:lucky\s+draw|you\s+are\s+(?:a\s+)?winner|congratulations\s+(?:you\s+are\s+)?(?:a\s+)?winner|"
    r"exclusive\s+giveaway|prize\s+notification|surprise\s+gift|lottery\s+winner|jackpot\s+winner|"
    r"sweepstakes|winning\s+notification|selected\s+winner|claim\s+your\s+winnings|prize\s+money)\b|"
    r"\b(?:cash\s+bonus|bonus\s+reward|free\s+cashback|gift\s+card|reward\s+points|"
    r"special\s+reward|surprise\s+gift|prize\s+money|instant\s+loan\s+approval|"
    r"guaranteed\s+returns|risk[- ]free\s+investment|double\s+your\s+money|"
    r"unclaimed\s+funds|free\s+investment\s+bonus)\b.{0,60}\b"
    r"(?:claim|redeem|collect|activate|receive|giveaway|prize|offer|reward|bonus)\b|"
    r"\b(?:claim|redeem|collect|activate|receive|giveaway|prize|offer|reward|bonus)\b.{0,60}\b"
    r"(?:cash\s+bonus|bonus\s+reward|free\s+cashback|gift\s+card|reward\s+points|"
    r"special\s+reward|surprise\s+gift|prize\s+money|instant\s+loan\s+approval|"
    r"guaranteed\s+returns|risk[- ]free\s+investment|double\s+your\s+money|"
    r"unclaimed\s+funds|free\s+investment\s+bonus)\b|"
    r"\bcash\s+prize\b|\bmoney\s+reward\b|\bcash\s+reward\b|"
    r"\b(?:limited[- ]time|limited\s+time\s+only)\b.{0,50}\b(?:discount|offer|deal|sale)\b",
    re.IGNORECASE,
)
_DECEPTIVE_PRIZE_CONTEXT_RE = re.compile(
    r"\b(?:spin\s+the\s+wheel|spin[- ]and[- ]win|spin\s+to\s+win|"
    r"lucky\s+draw|sweepstakes|lottery\s+winner|jackpot\s+winner|"
    r"winning\s+notification|prize\s+notification|selected\s+(?:as\s+)?(?:a\s+)?winner|"
    r"lucky\s+winner|you\s+(?:have\s+)?won|surprise\s+(?:gift|prize)|"
    r"free\s+(?:iphone|smartphone|phone|electronic\s+device|laptop|tablet))\b|"
    r"\blimited[- ]time\b.{0,60}\b(?:prize|reward|gift|voucher|winner)\b",
    re.IGNORECASE,
)
_PRIZE_REWARD_CLAIM_RE = re.compile(
    r"\b(?:you\s+(?:have\s+)?won|congratulations.{0,50}\bwon|"
    r"selected\s+(?:as\s+)?(?:a\s+)?winner)\b.{0,80}\b"
    r"(?:cash\s+bonus|cash\s+prize|prize\s+money|prize|winnings|reward|"
    r"gift\s+card|gift\s+voucher|voucher|surprise\s+gift|free\s+gift|"
    r"iphone|smartphone|phone|device|laptop|tablet)\b|"
    r"\b(?:claim|redeem|collect|activate|get)\b.{0,45}\b"
    r"(?:your\s+|the\s+|a\s+)?(?:cash\s+bonus|cash\s+prize|prize|winnings|"
    r"reward|gift\s+card|gift\s+voucher|voucher|surprise\s+gift|free\s+gift|"
    r"free\s+(?:iphone|smartphone|phone|device|laptop|tablet)|"
    r"(?:iphone|smartphone|phone|device|laptop|tablet))\b|"
    r"\b(?:prize|winnings|reward|gift\s+card|gift\s+voucher|voucher)\b"
    r".{0,45}\b(?:claim|redeem|collect)\b",
    re.IGNORECASE,
)
_PROMO_CTA_RE = re.compile(
    r"\b(?:shop\s+now|buy\s+now|act\s+now|claim\s+now|collect\s+now|click\s+to\s+claim|"
    r"activate\s+your\s+reward|get\s+your\s+free\s+gift|verify\s+to\s+receive|claim\s+before\s+expiry|"
    r"claim\s+your\s+(?:prize|reward|bonus|winnings)|redeem\s+your\s+reward|collect\s+your\s+reward|"
    r"browse\s+(?:our|the)\s+(?:collection|offers)|"
    r"claim\s+(?:(?:a|an|the|your)\s+)?(?:\d{1,2}%\s+)?(?:discount|coupon|deal|offer)(?:\s+code)?(?:\s+(?:now|today))?|"
    r"shop\s+(?:immediately|today)|buy\s+before\s+(?:the\s+)?(?:offer|deal|sale)\s+(?:expires|ends)|"
    r"grab\s+(?:the\s+|your\s+)?deal|redeem\s+(?:now|today)|"
    r"upgrade\s+today|order\s+today|"
    r"apply\s+(?:now|today)|register\s+(?:now|today)|enroll\s+(?:now|today)|"
    r"book\s+(?:now|today)|get\s+started\s+today|subscribe\s+now)\b", re.IGNORECASE)
_CONTEXTUAL_PROMO_CTA_RE = re.compile(
    r"\benter\b.{0,35}\b(?:to\s+win|for\s+(?:a\s+)?chance\s+to\s+win)\b|"
    r"\bspin\s+(?:the\s+)?wheel\b.{0,45}\b(?:to\s+(?:win|claim|redeem)|win|chance|prize|reward|voucher)\b|"
    r"\bclaim\b.{0,40}\b(?:your\s+|a\s+|the\s+)?(?:cash\s+)?(?:prize|reward|giveaway|discount|offer|voucher|gift|free\s+(?:gift|product|device|iphone|smartphone|laptop))\b|"
    r"\bcollect\s+(?:your\s+)?(?:free\s+)?(?:gift|prize|reward|voucher)\b|"
    r"\bredeem\s+(?:your\s+)?(?:voucher|reward|prize|gift)\s+(?:now|today)\b|"
    r"\b(?:click|tap)\s+(?:here|below)\s+to\s+(?:claim|enter|redeem|shop|spin)\b|"
    r"\buse\s+(?:this\s+)?(?:promo(?:tion)?\s+)?code\s+to\s+(?:save|redeem|claim)\b",
    re.IGNORECASE,
)
_NEGATED_PROMO_ACTION_RE = re.compile(
    r"\b(?:do\s+not|don't|never|avoid|beware\s+of)\s+(?:\w+\s+){0,3}$",
    re.IGNORECASE,
)
_BULK_CUE_RE = re.compile(
    r"\b(?:unsubscribe|manage\s+(?:email\s+)?preferences|view\s+in\s+browser|"
    r"newsletter|weekly\s+digest|monthly\s+update|mailing\s+list|"
    r"sent\s+to\s+subscribers)\b", re.IGNORECASE)
_VISIBLE_URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"']+", re.IGNORECASE)
_EXPLICIT_UNSOLICITED_RE = re.compile(
    r"\b(?:you\s+(?:did\s+not|never)\s+(?:sign(?:ed)?\s+up|subscribe(?:d)?)|"
    r"you\s+(?:did\s+not|never)\s+request(?:ed)?\s+(?:(?:this|these|the)\s+)?"
    r"(?:advertising|advertisement|ads?|marketing(?:\s+(?:message|email|campaign))?|"
    r"promotional\s+(?:offer|campaign|message|email)|offers?|promotions?)|"
    r"without\s+your\s+(?:consent|permission)|"
    r"your\s+(?:email|address)\s+(?:was\s+)?(?:purchased|bought)|"
    r"we\s+added\s+your\s+(?:email|address)\s+without|"
    r"unsolicited\s+(?:advertising|advertisement|ads?|promotions?|"
    r"promotional\s+(?:offer|campaign|message|email)|marketing|email))\b", re.IGNORECASE)
_ACCOUNT_THREAT_RE = re.compile(
    r"\b(?:account|profile|access)\s+(?:has\s+been\s+|was\s+)?"
    r"(?:suspended|locked|disabled|compromised|restricted|will\s+be\s+closed)\b|"
    r"\b(?:unusual|suspicious)\s+(?:account\s+)?activity\b", re.IGNORECASE)
_CREDENTIAL_REQUEST_RE = re.compile(
    r"\b(?:enter|submit|provide|send|share|reply\s+with|confirm)\s+(?:your\s+)?"
    r"(?:password|credentials|login\s+details|card\s+(?:number|details)|bank\s+details)\b",
    re.IGNORECASE)
_CODE_SHARING_REQUEST_RE = re.compile(
    r"\b(?:send|share|reply\s+with|email\s+us|tell\s+us)\s+(?:your\s+)?"
    r"(?:security|verification|one[- ]time|sign[ -]?in)?\s*code\b", re.IGNORECASE)
_SAFE_CODE_NOTICE_RE = re.compile(
    r"\b(?:do\s+not|don't|never)\s+share\s+(?:(?:this|your)\s+)?"
    r"(?:(?:security|verification|one[- ]time|sign[ -]?in)\s+)?(?:code|passcode)\b", re.IGNORECASE)


def _text_field(value: Any, name: str) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError(f"{name} must be text or None")
    return value


_CAMPAIGN_HEADER_NAMES = {
    "feedback-id", "x-campaign", "x-campaign-id", "x-mailchimp-id",
    "x-mailgun-tag", "x-sg-id", "x-ses-message-tags",
}


def _distribution_signals(
    headers: Mapping[str, Any] | None,
    distribution_evidence: Mapping[str, Any] | None,
) -> tuple[bool, tuple[str, ...]]:
    """Return bulk evidence only when independent header/history signals agree."""
    normalized = {
        str(name).casefold().replace("_", "-"): str(value).strip()
        for name, value in (headers.items() if isinstance(headers, Mapping) else ())
        if value is not None and str(value).strip()
    }
    has_list_id = bool(normalized.get("list-id"))
    has_unsubscribe = bool(normalized.get("list-unsubscribe"))
    precedence = any(
        token in {"bulk", "list", "junk"}
        for token in re.split(r"[\s,;]+", normalized.get("precedence", "").casefold())
    )
    has_campaign_id = any(
        value for name, value in normalized.items()
        if name in _CAMPAIGN_HEADER_NAMES
        or name.startswith(("x-campaign-", "x-mc-", "x-mailchimp-", "x-mailgun-"))
    )
    signals = []
    if has_list_id:
        signals.append("list-id")
    if has_unsubscribe:
        signals.append("list-unsubscribe")
    if precedence:
        signals.append("precedence")
    if has_campaign_id:
        signals.append("campaign-header")

    repeated_campaign = False
    if isinstance(distribution_evidence, Mapping):
        count = distribution_evidence.get("near_duplicate_count")
        recipients = distribution_evidence.get("distinct_recipient_count")
        if (isinstance(count, int) and not isinstance(count, bool)
                and isinstance(recipients, int) and not isinstance(recipients, bool)):
            repeated_campaign = count >= 3 and recipients >= 2
            if repeated_campaign:
                signals.append("near-duplicate-distribution")

    # One header can describe a normal newsletter. Require independent
    # evidence of list membership plus bulk/campaign metadata, or measured
    # repeated distribution across multiple recipients.
    header_bulk = (
        (has_list_id and (precedence or has_campaign_id or has_unsubscribe))
        or (precedence and has_campaign_id)
        or (has_unsubscribe and has_campaign_id)
    )
    return header_bulk or repeated_campaign, tuple(signals)


def _has_contextual_promotional_offer(
    subject: str,
    body: str,
    sender: str = "",
    headers: Mapping[str, Any] | None = None,
) -> bool:
    """Recognize an offer from combined commercial context, not a lone token.

    Sender role and campaign/list metadata only corroborate offer language;
    neither proves consent, brand ownership, or unsolicited intent.
    """
    subject_text = subject or ""
    body_text = body or ""
    full_text = f"{subject_text}\n{body_text}"
    body_base_offer = bool(_PROMO_OFFER_RE.search(body_text))
    subject_base_offer = bool(_PROMO_OFFER_RE.search(subject_text))
    body_reward_context = bool(_CONTEXTUAL_REWARD_OFFER_RE.search(body_text))
    subject_reward_context = bool(_CONTEXTUAL_REWARD_OFFER_RE.search(subject_text))
    body_value_context = bool(_PROMO_VALUE_CONTEXT_RE.search(body_text))
    body_campaign_context = bool(_PROMO_CAMPAIGN_CONTEXT_RE.search(body_text))
    body_cta = _has_contextual_promotional_cta(body_text)
    body_free_access_offer = bool(_FREE_ACCESS_OFFER_RE.search(body_text))
    body_service_context = bool(_FREE_ACCESS_SERVICE_CONTEXT_RE.search(body_text))
    editorial_discovery_campaign = bool(
        _EDITORIAL_RECOMMENDATION_RE.search(body_text)
        and _EDITORIAL_DISCOVERY_ACTION_RE.search(body_text)
        and _EDITORIAL_CURATION_RE.search(body_text)
    )
    body_commerce_context = bool(re.search(
        r"\b(?:shop|store|cart|checkout|collection|products?|items?|orders?|"
        r"purchase|shipping|delivery|redeem|shopping)\b",
        body_text,
        re.IGNORECASE,
    ))
    sender_address = parseaddr(sender or "")[1]
    local_part = sender_address.split("@", 1)[0] if "@" in sender_address else ""
    sender_role_context = bool(_PROMO_SENDER_ROLE_RE.search(local_part))
    has_campaign_metadata, _signals = _distribution_signals(headers, None)
    if _PROMO_INFORMATIONAL_NEGATION_RE.search(full_text) and not body_cta:
        return False

    # Clear prize/reward propositions and quantified/per-item commercial
    # benefits are contextual evidence on their own; a matching action is not
    # required merely to recognize purpose (it remains a separate Spam gate).
    if body_reward_context or body_value_context:
        return True
    # Product access offered for free is a promotional benefit when the body
    # connects the free access to actual service or product use. It does not
    # establish sender identity or unsolicited intent.
    if body_free_access_offer and body_service_context:
        return True
    # Editorial discovery campaigns can promote content without discounts or
    # prizes. Require a content type, a discovery action, and curation context;
    # this identifies purpose only and never satisfies a Spam gate by itself.
    if editorial_discovery_campaign:
        return True
    if (subject_reward_context or subject_base_offer) and (
        body_cta or body_commerce_context or body_campaign_context
    ):
        return True
    # A campaign/list header can corroborate promotional purpose only when
    # promotional wording also appears in the body; it never establishes
    # recipient consent, brand identity, or unsolicited intent.
    if body_base_offer and has_campaign_metadata:
        return True
    # Generic offer words need a second independent contextual cue. This
    # catches subject/body splits and campaign copy while rejecting isolated
    # mentions such as a receipt discussing a discount in passing.
    contextual_support = sum((
        body_cta,
        body_commerce_context,
        body_campaign_context,
        bool(sender_role_context and (body_value_context or body_commerce_context)),
        bool(has_campaign_metadata and body_campaign_context),
    ))
    return body_base_offer and contextual_support >= 1


def _has_contextual_promotional_cta(body: str) -> bool:
    """Recognize an affirmative promotional action, excluding warnings/negations."""
    body_text = body or ""
    for pattern in (_PROMO_CTA_RE, _CONTEXTUAL_PROMO_CTA_RE, _FREE_ACCESS_OFFER_RE):
        for match in pattern.finditer(body_text):
            if _NEGATED_PROMO_ACTION_RE.search(body_text[max(0, match.start() - 48):match.start()]):
                continue
            return True
    return False


def _has_deceptive_prize_reward_campaign(subject: str, body: str) -> bool:
    """Require award/winner context, a specific prize claim, and an affirmative CTA."""
    full_text = f"{subject or ''}\n{body or ''}"
    return bool(
        _DECEPTIVE_PRIZE_CONTEXT_RE.search(full_text)
        and _PRIZE_REWARD_CLAIM_RE.search(full_text)
        and _has_contextual_promotional_cta(body or "")
    )


def _normalize_domain(value: Any) -> str:
    """Normalize a domain-like value without accepting URLs or malformed input."""
    domain = str(value or "").strip().casefold().rstrip(".")
    if not domain or any(token in domain for token in ("/", "@", ":", " ")):
        return ""
    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError:
        return ""
    if len(domain) > 253 or not re.fullmatch(
        r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
        domain,
    ):
        return ""
    return domain


def _verified_brand_domain_registry() -> dict[str, str]:
    """Load operator-provisioned brand -> authorized domain associations.

    Format: {"Brand Name": ["brand.example", "mail.brand.example"]}.
    The value must be trusted deployment configuration; no message fields are
    consulted. Invalid or absent configuration fails closed to an empty map.
    """
    raw = os.environ.get(VERIFIED_BRAND_DOMAIN_ENV, "")
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    if not isinstance(data, Mapping):
        return {}
    registry: dict[str, str] = {}
    for brand, domains in data.items():
        if not isinstance(brand, str) or not brand.strip() or not isinstance(domains, list):
            continue
        for candidate in domains:
            domain = _normalize_domain(candidate)
            if domain and domain not in registry:
                registry[domain] = brand.strip()
    return registry


def _domains_aligned(left: str, right: str) -> bool:
    """Conservative organizational-domain alignment using label boundaries."""
    return bool(left and right and (
        left == right or left.endswith("." + right) or right.endswith("." + left)
    ))


def _trusted_authentication_services() -> set[str]:
    """Read trusted Authentication-Results producers from server configuration."""
    return {
        domain
        for value in os.environ.get(TRUSTED_AUTH_SERVICE_ENV, "").split(",")
        if (domain := _normalize_domain(value))
    }


def _auth_result_domains(headers: Mapping[str, Any] | None) -> tuple[str, str, str] | None:
    """Return SPF, DKIM and DMARC authenticated domains from Authentication-Results."""
    trusted_services = _trusted_authentication_services()
    if not trusted_services:
        return None
    values: list[str] = []
    if isinstance(headers, Mapping):
        for name, value in headers.items():
            if str(name).casefold().replace("_", "-") != "authentication-results":
                continue
            candidates = value if isinstance(value, (list, tuple)) else (value,)
            values.extend(str(item) for item in candidates if item is not None)
    for value in values:
        auth_service = _normalize_domain(value.split(";", 1)[0])
        if not auth_service or auth_service not in trusted_services:
            continue
        spf_pass = re.search(r"(?:^|[;\s])spf\s*=\s*pass\b", value, re.I)
        dkim_pass = re.search(r"(?:^|[;\s])dkim\s*=\s*pass\b", value, re.I)
        dmarc_pass = re.search(r"(?:^|[;\s])dmarc\s*=\s*pass\b", value, re.I)
        spf = re.search(r"\bsmtp\.mailfrom\s*=\s*<?([^;\s>]+)", value, re.I)
        dkim = re.search(r"\bheader\.d\s*=\s*([a-z0-9.-]+)", value, re.I)
        dmarc = re.search(r"\bheader\.from\s*=\s*([a-z0-9.-]+)", value, re.I)
        if not all((spf_pass, dkim_pass, dmarc_pass, spf, dkim, dmarc)):
            continue
        spf_identity = spf.group(1)
        spf_domain = spf_identity.rsplit("@", 1)[-1].strip().strip("<>")
        domains = tuple(_normalize_domain(item) for item in (
            spf_domain, dkim.group(1), dmarc.group(1)
        ))
        if all(domains):
            return domains  # type: ignore[return-value]
    return None


def _verified_brand_sender(sender: str, headers: Mapping[str, Any] | None) -> tuple[bool, str | None]:
    """Require a configured brand-domain association and aligned passing auth."""
    _display_name, address = parseaddr(sender or "")
    if "@" not in address:
        return False, None
    sender_domain = _normalize_domain(address.rsplit("@", 1)[-1])
    registry = _verified_brand_domain_registry()
    association = next((
        (registered_domain, brand)
        for registered_domain, brand in sorted(registry.items(), key=lambda item: len(item[0]), reverse=True)
        if sender_domain == registered_domain or sender_domain.endswith("." + registered_domain)
    ), None)
    auth_domains = _auth_result_domains(headers)
    if association is None or auth_domains is None:
        return False, None
    if not all(_domains_aligned(sender_domain, domain) for domain in auth_domains):
        return False, None
    return True, association[1]


def _evidence_rule(
    subject: str,
    body: str,
    original_prediction: str,
    headers: Mapping[str, Any] | None = None,
    distribution_evidence: Mapping[str, Any] | None = None,
    verified_recipient_reported_unwanted: bool = False,
    verified_recipient_subscription_status: str = "unknown",
    sender: str = "",
) -> tuple[str | None, str | None, str | None]:
    """Apply high-precision POC2 rules using content and available distribution evidence."""
    subject_text = subject.casefold()
    body_text = body.casefold()
    full_text = f"{subject}\n{body}"

    subject_transaction = bool(_TRANSACTION_SUBJECT_RE.search(subject_text))
    body_transaction = bool(_TRANSACTION_BODY_RE.search(body_text))
    transaction_detail = bool(_TRANSACTION_DETAIL_RE.search(body_text))
    transaction_signal = subject_transaction and body_transaction

    subject_account = bool(_ACCOUNT_SUBJECT_RE.search(subject_text))
    body_account = bool(_ACCOUNT_BODY_RE.search(body_text))
    verification_event = bool(
        _VERIFICATION_SUBJECT_RE.search(subject_text)
        and _VERIFICATION_BODY_RE.search(body_text)
    )
    product_onboarding = bool(
        _PRODUCT_ONBOARDING_SUBJECT_RE.search(subject_text)
        and _PRODUCT_ONBOARDING_BODY_RE.search(body_text)
    )
    certificate_event = bool(
        _CERTIFICATE_SUBJECT_RE.search(subject_text)
        and _CERTIFICATE_BODY_RE.search(body_text)
    )
    delivered_code = bool(
        re.search(r"\b(?:verification|security|sign[ -]?in|one[- ]time)\s+code\b", full_text, re.I)
        and _CODE_VALUE_RE.search(body_text)
    )
    account_event = (subject_account and (body_account or delivered_code)) or verification_event

    promotional_offer = _has_contextual_promotional_offer(
        subject, body, sender=sender, headers=headers
    )
    promotional_cta = _has_contextual_promotional_cta(body_text)
    bulk_cue = bool(_BULK_CUE_RE.search(full_text))
    bulk_distribution, distribution_signals = _distribution_signals(
        headers, distribution_evidence
    )
    bulk_promotion = (
        promotional_offer and promotional_cta
        and (bulk_cue or bulk_distribution)
    )
    verified_brand_sender, _verified_brand_name = _verified_brand_sender(sender, headers)
    multiple_visible_links = len(_VISIBLE_URL_RE.findall(body)) >= 3
    subscription_status = str(verified_recipient_subscription_status or "unknown").casefold()
    if subscription_status not in {"subscribed", "not_subscribed", "unknown"}:
        subscription_status = "unknown"
    known_subscribed = subscription_status == "subscribed"
    recipient_reported_unwanted = (
        verified_recipient_reported_unwanted is True and not known_subscribed
    )
    # Unsolicited intent must come from body context or trusted, account-scoped
    # feedback. A subject alone is not sufficient.
    explicitly_unsolicited = bool(
        _EXPLICIT_UNSOLICITED_RE.search(body_text) or recipient_reported_unwanted
    )
    threat = bool(_ACCOUNT_THREAT_RE.search(full_text))
    credential_request = bool(_CREDENTIAL_REQUEST_RE.search(full_text))

    code_sharing_request = bool(_CODE_SHARING_REQUEST_RE.search(full_text))
    if _SAFE_CODE_NOTICE_RE.search(full_text):
        code_sharing_request = False
    credential_request = credential_request or code_sharing_request
    if threat or credential_request:
        return (
            "review", "ACCOUNT_THREAT_REVIEW",
            "An account threat or sensitive-credential request requires independent review; POC2 does not infer Spam from it.",
        )
    deceptive_prize_reward_campaign = _has_deceptive_prize_reward_campaign(subject, body)
    if deceptive_prize_reward_campaign:
        return (
            "spam", "DECEPTIVE_PRIZE_REWARD_CLAIM",
            "A contextual winner/giveaway signal, a specific prize or reward claim, and an affirmative call to action are present.",
        )
    if known_subscribed and promotional_offer and verified_brand_sender:
        return (
            "non-spam", "SUBSCRIBED_PROMOTION",
            "The sender domain is associated with the promoted brand, all three authentication methods pass and align, and trusted recipient context identifies an active subscription.",
        )
    if transaction_signal:
        if transaction_detail or _TRANSACTION_STATUS_RE.search(body_text):
            return (
                "non-spam", "TRANSACTIONAL_EVENT",
                "Subject and body describe a completed transaction with corroborating event details.",
            )
    if (account_event or product_onboarding or certificate_event) and (
        promotional_offer or promotional_cta
    ):
        return (
            "review", "CONFLICTING_EVIDENCE",
            "A specific account or service event conflicts with promotional solicitation.",
        )
    if account_event and not (promotional_offer or promotional_cta or credential_request or threat):
        return (
            "non-spam", "ACCOUNT_VERIFICATION" if verification_event else "ACCOUNT_EVENT",
            "Subject and body describe a specific account or app event without a sales pitch or credential request.",
        )
    if product_onboarding and not (promotional_offer or promotional_cta or threat or credential_request):
        return (
            "non-spam", "PRODUCT_ONBOARDING",
            "Subject and body describe a specific product feature or setup activity rather than an unsolicited advertisement.",
        )
    if certificate_event and not (promotional_offer or promotional_cta or threat or credential_request):
        return (
            "non-spam", "CERTIFICATE_NOTIFICATION",
            "Subject and body describe a specific course or training certificate being issued or made available.",
        )
    if verified_brand_sender and promotional_offer:
        return (
            "non-spam", "VERIFIED_BRAND_PROMOTION",
            "An operator-verified brand-domain association and aligned passing SPF, DKIM, and DMARC support this brand's promotional message.",
        )
    if (explicitly_unsolicited and promotional_offer and promotional_cta
            and bulk_distribution and not (known_subscribed and verified_brand_sender)):
        evidence_list = ", ".join(distribution_signals)
        return (
            "spam", "UNSOLICITED_BULK_PROMOTION",
            "The message has explicit or verified recipient-reported unwanted intent, contextual promotional offer content, an affirmative promotional action, and corroborated bulk-distribution evidence"
            + (f" ({evidence_list})." if evidence_list else "."),
        )
    clear_advertisement = promotional_offer and promotional_cta
    # A recognized promotion without a confidently verified sender must not
    # fall through to Ham merely because the CTA or ML Spam evidence is weak.
    uncertain_campaign = (promotional_offer and not verified_brand_sender) or clear_advertisement or (
        original_prediction == "spam"
        and (promotional_offer or promotional_cta or bulk_cue or multiple_visible_links)
    )
    if uncertain_campaign:
        return (
            "review", "PROMOTIONAL_UNCERTAIN",
            "Promotional solicitation is present, but unsolicited bulk distribution and recipient consent are not sufficiently established.",
        )
    if original_prediction == "spam":
        return (
            "review", "SPAM_EVIDENCE_INSUFFICIENT",
            "The model supports Spam, but the message lacks both meaningful unsolicited-intent and sufficient bulk-distribution evidence.",
        )
    return None, None, None


def _spam_evidence_summary(
    subject: str,
    body: str,
    headers: Mapping[str, Any] | None = None,
    distribution_evidence: Mapping[str, Any] | None = None,
    verified_recipient_reported_unwanted: bool = False,
    verified_recipient_subscription_status: str = "unknown",
    sender: str = "",
) -> dict[str, Any]:
    """Return content-free evidence flags used by the final Spam policy."""
    full_text = f"{subject}\n{body}"
    bulk_distribution, distribution_signals = _distribution_signals(
        headers, distribution_evidence
    )
    subscription_status = str(verified_recipient_subscription_status or "unknown").casefold()
    if subscription_status not in {"subscribed", "not_subscribed", "unknown"}:
        subscription_status = "unknown"
    recipient_reported_unwanted = (
        verified_recipient_reported_unwanted is True
        and subscription_status != "subscribed"
    )
    verified_brand_sender, _verified_brand_name = _verified_brand_sender(sender, headers)
    return {
        "unsolicited_intent": bool(
            _EXPLICIT_UNSOLICITED_RE.search(body) or recipient_reported_unwanted
        ),
        "recipient_reported_unwanted": recipient_reported_unwanted,
        "recipient_subscription_status": subscription_status,
        "verified_brand_sender": verified_brand_sender,
        "promotional_offer": _has_contextual_promotional_offer(
            subject, body, sender=sender, headers=headers
        ),
        "call_to_action": _has_contextual_promotional_cta(body),
        "deceptive_prize_reward_campaign": _has_deceptive_prize_reward_campaign(subject, body),
        "bulk_distribution": bulk_distribution,
        "distribution_signal_codes": list(distribution_signals),
    }


@lru_cache(maxsize=1)
def load_selected_model():
    """Load and validate the selected artifact once per process."""
    if not MODEL_PATH.is_file():
        raise POC2ModelError(f"Selected POC2 model is missing: {MODEL_PATH}")

    try:
        digest = hashlib.sha256(MODEL_PATH.read_bytes()).hexdigest()
    except OSError as exc:
        raise POC2ModelError(f"Could not read selected POC2 model ({type(exc).__name__})") from exc
    if digest != EXPECTED_SHA256:
        raise POC2ModelError(
            "Selected POC2 model SHA-256 mismatch; refusing to load an unexpected artifact"
        )

    try:
        model = joblib.load(MODEL_PATH)
    except Exception as exc:
        raise POC2ModelError(f"Could not load selected POC2 model ({type(exc).__name__})") from exc

    classes = getattr(model, "classes_", None)
    if classes is None or list(classes) != [0, 1]:
        raise POC2ModelError("Selected POC2 model does not have the expected class order [0, 1]")
    if not getattr(model, "steps", None) or len(model.steps) < 2:
        raise POC2ModelError("Selected POC2 artifact is not a fitted sklearn Pipeline")
    classifier = model.steps[-1][1]
    if not callable(getattr(model[:-1], "transform", None)) or not callable(
        getattr(classifier, "predict", None)
    ) or not callable(getattr(classifier, "decision_function", None)):
        raise POC2ModelError("Selected POC2 artifact is not a prediction-capable LinearSVC Pipeline")
    return model


def unavailable_poc2_result() -> dict[str, Any]:
    """Stable POC2 response shape when the model cannot score an input."""
    return {
        "prediction": "unavailable",
        "original_ml_prediction": "unavailable",
        "final_prediction": "unavailable",
        "raw_prediction": "unavailable",
        "class_id": None,
        "label": "Unavailable",
        "decision_score": None,
        "score_type": "unavailable",
        "confidence": None,
        "confidence_note": "Selected POC2 model is unavailable; no probability was produced.",
        "decision_status": "unavailable",
        "review_reason": None,
        "rule_applied": False,
        "rule_code": None,
        "rule_reason": None,
        "spam_evidence": {
            "unsolicited_intent": False,
            "recipient_reported_unwanted": False,
            "recipient_subscription_status": "unknown",
        "verified_brand_sender": False,
            "promotional_offer": False,
            "call_to_action": False,
            "bulk_distribution": False,
            "distribution_signal_codes": [],
        },
        "model_path": str(MODEL_PATH),
        "model_sha256": None,
    }


def predict_poc2_email(
    *, subject: str | None = "", body: str | None = "", sender: str | None = "",
    receiver: str | None = "", headers: Mapping[str, Any] | None = None,
    distribution_evidence: Mapping[str, Any] | None = None,
    verified_recipient_reported_unwanted: bool = False,
    verified_recipient_subscription_status: str = "unknown",
) -> dict[str, Any]:
    """Return a POC2 Ham/Spam prediction using the exact training text layout.

    Missing fields are represented as empty strings. The returned LinearSVC
    margin is a signed decision score, not a probability or calibrated confidence.
    """
    subject_text = _text_field(subject, "subject")
    body_text = _text_field(body, "body")
    sender_text = _text_field(sender, "sender")
    receiver_text = _text_field(receiver, "receiver")
    subject_text = subject_text[:MAX_SUBJECT_CHARS]
    body_text = body_text[:MAX_BODY_CHARS]
    sender_text = sender_text[:MAX_ADDRESS_CHARS]
    receiver_text = receiver_text[:MAX_ADDRESS_CHARS]
    if not any(value.strip() for value in (subject_text, body_text, sender_text, receiver_text)):
        raise ValueError("Provide at least one non-empty email field for POC2 classification")

    # Keep this identical to training: no extra lowercasing, URL rewriting,
    # sender-token engineering, or subject duplication.
    model_input = compose_email(subject_text, body_text, sender_text, receiver_text)
    model = load_selected_model()
    try:
        features = model[:-1].transform([model_input])
        classifier = model.steps[-1][1]
        class_id = int(classifier.predict(features)[0])
        decision_score = float(classifier.decision_function(features)[0])
    except Exception as exc:
        raise POC2ModelError(f"POC2 inference failed ({type(exc).__name__})") from exc

    if class_id not in (0, 1) or not math.isfinite(decision_score):
        raise POC2ModelError("POC2 model returned an invalid prediction or decision score")

    raw_prediction = "spam" if class_id == 1 else "non-spam"
    if abs(decision_score - DECISION_THRESHOLD) < REVIEW_BAND:
        prediction = "review"
        label = "Needs Review"
        decision_status = "needs_review"
        review_reason = "LinearSVC decision margin is inside the +/-0.30 review band; the binary prediction is uncertain."
    elif decision_score >= DECISION_THRESHOLD + REVIEW_BAND:
        prediction = "spam"
        label = "Spam"
        decision_status = "classified"
        review_reason = None
    else:
        prediction = "non-spam"
        label = "Ham/Legitimate"
        decision_status = "classified"
        review_reason = None
    original_prediction = prediction
    rule_prediction, rule_code, rule_reason = _evidence_rule(
        subject_text, body_text, original_prediction, headers, distribution_evidence,
        verified_recipient_reported_unwanted=verified_recipient_reported_unwanted,
        verified_recipient_subscription_status=verified_recipient_subscription_status,
        sender=sender_text,
    )
    if rule_prediction is not None:
        prediction = rule_prediction
        if prediction == "spam":
            label = "Spam"
            decision_status = "classified"
            review_reason = None
        elif prediction == "non-spam":
            label = "Ham/Legitimate"
            decision_status = "classified"
            review_reason = None
        else:
            label = "Needs Review"
            decision_status = "needs_review"
            review_reason = rule_reason
    spam_evidence = _spam_evidence_summary(
        subject_text, body_text, headers, distribution_evidence,
        verified_recipient_reported_unwanted=verified_recipient_reported_unwanted,
        verified_recipient_subscription_status=verified_recipient_subscription_status,
        sender=sender_text,
    )
    # Defense in depth: Spam requires either the standard four gates or the
    # narrow contextual deceptive prize/reward condition above.
    standard_spam_evidence = all((
        spam_evidence["unsolicited_intent"],
        spam_evidence["promotional_offer"],
        spam_evidence["call_to_action"],
        spam_evidence["bulk_distribution"],
    ))
    specific_prize_evidence = spam_evidence["deceptive_prize_reward_campaign"]
    if prediction == "spam" and not (standard_spam_evidence or specific_prize_evidence):
        prediction = "review"
        label = "Needs Review"
        decision_status = "needs_review"
        rule_code = "SPAM_EVIDENCE_INSUFFICIENT"
        rule_reason = (
            "The final Spam gate requires explicit unsolicited intent, a promotional offer and call to action, "
            "and sufficient bulk-distribution evidence, or a contextual deceptive prize/reward claim with an affirmative CTA."
        )
        review_reason = rule_reason
    return {
        "prediction": prediction,
        "original_ml_prediction": original_prediction,
        "thresholded_prediction": original_prediction,
        "final_prediction": prediction,
        "raw_prediction": raw_prediction,
        "class_id": class_id,
        "label": label,
        "decision_score": decision_score,
        "score_type": "Uncalibrated LinearSVC class-1 decision margin; threshold 0; not a probability",
        "confidence": None,
        "confidence_note": "LinearSVC decision score is uncalibrated and is not a probability.",
        "decision_status": decision_status,
        "review_reason": review_reason,
        "rule_applied": rule_code is not None,
        "rule_code": rule_code,
        "rule_reason": rule_reason,
        "spam_evidence": spam_evidence,
        "model_path": str(MODEL_PATH),
        "model_sha256": EXPECTED_SHA256,
    }
