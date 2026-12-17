"""Conservative POC3 review routing for transaction-shaped notifications.

This module never declares an email safe. It can move a model Phishing result
to Review when message content and sender-domain evidence are consistent and
no independent high-risk evidence is available. The original model result is
preserved in the output for visibility.
"""
from __future__ import annotations

import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from urllib.parse import urlsplit


MAX_REVIEWABLE_PHISHING_MARGIN = 1.25

_FINANCIAL_CONTEXT = re.compile(
    r"\b(?:upi|imps|neft|rtgs|bank(?:ing)?|transaction|payment|debit(?:ed)?|credit(?:ed)?)\b",
    re.I,
)
_TRANSACTION_EVENT = re.compile(
    r"\b(?:credited|debited|transferred|transfer|payment received|received|"
    r"transaction (?:alert|successful|completed)|withdrawn|spent|deposit(?:ed)?|receipt)\b",
    re.I,
)
_TRANSACTION_DETAIL = re.compile(
    r"(?:₹|\bINR\b|\b(?:txn|transaction|reference|ref(?:erence)? no\.?|"
    r"a/c|account ending|available balance|closing balance)\b|\b\d[\d,]*\.\d{2}\b)",
    re.I,
)
_SENSITIVE_REQUEST = re.compile(
    r"\b(?:share|send|provide|enter|confirm|submit|reply with)\b.{0,70}"
    r"\b(?:otp|one[- ]time password|pin|cvv|password|passcode|login credentials)\b"
    r"|\b(?:otp|one[- ]time password|pin|cvv|password|passcode|login credentials)\b"
    r".{0,70}\b(?:share|send|provide|enter|confirm|submit|reply with)\b",
    re.I | re.S,
)
_THREATENING_VERIFY = re.compile(
    r"\b(?:account (?:suspended|locked|blocked|will be closed)|urgent.{0,50}verify|"
    r"verify.{0,50}(?:immediately|now|within))\b",
    re.I,
)
_SUSPICIOUS_ACTION_FLOW = re.compile(
    r"\b(?:click|log\s*in|sign\s*in|verify|confirm|update|activate|restore|"
    r"download|fill\s+out|reply\s+with|respond\s+to|register|view\s+accounts|"
    r"accept\s+(?:the\s+)?payment|open\s+(?:the\s+)?(?:attachment|account))\b",
    re.I,
)
_GENERIC_SENDER_WORDS = {
    "account", "alert", "alerts", "bank", "card", "care", "credit", "debit", "customer", "customers",
    "email", "info", "mail", "message", "messages", "notification", "notifications", "statement", "bill",
    "noreply", "no", "reply", "official", "online", "service", "services", "secure",
    "security", "support", "team", "the", "update", "updates",
}
_COMMON_TWO_LEVEL_SUFFIXES = {
    "ac.uk", "co.in", "co.uk", "com.au", "com.br", "com.cn", "com.mx", "com.sg",
    "com.tr", "com.tw", "co.nz", "co.za", "gov.uk", "net.au", "org.uk",
}
_URL_RE = re.compile(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", re.I)
_AUTH_STATUS_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)\b", re.I)


def _email_domain(value: str) -> str:
    _, address = parseaddr(str(value or ""))
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[1].strip().lower().rstrip(".")


def _host(url: str) -> str:
    candidate = url.strip().rstrip(".,;:!?)]}")
    if not re.match(r"^[a-z][a-z0-9+.-]*://", candidate, re.I):
        candidate = "https://" + candidate
    try:
        return (urlsplit(candidate).hostname or "").lower().removeprefix("www.").rstrip(".")
    except ValueError:
        return ""


def _aligned(host: str, sender_domain: str) -> bool:
    return bool(host and sender_domain and (host == sender_domain or host.endswith("." + sender_domain)))


def _registrable_domain(domain: str) -> str:
    labels = [label for label in str(domain or "").lower().split(".") if label]
    if len(labels) < 2:
        return ""
    suffix = ".".join(labels[-2:])
    take = 3 if suffix in _COMMON_TWO_LEVEL_SUFFIXES and len(labels) >= 3 else 2
    return ".".join(labels[-take:])


def _sender_identity_mismatch(sender: str, sender_domain: str, message_text: str) -> bool:
    display_name, address = parseaddr(str(sender or ""))
    registrable = _registrable_domain(sender_domain)
    domain_compact = re.sub(r"[^a-z0-9]", "", registrable)
    local_part = address.rsplit("@", 1)[0].lower() if "@" in address else ""
    local_compact = re.sub(r"[^a-z0-9]", "", local_part)
    display_tokens = [
        token.lower() for token in re.findall(r"[A-Za-z][A-Za-z0-9.-]{2,}", display_name)
        if token.lower() not in _GENERIC_SENDER_WORDS
    ]
    for token in display_tokens:
        if token not in domain_compact and token not in local_compact:
            return True

    # If the address local part itself makes a distinctive organization claim
    # repeated in the message, require that claim to agree with the domain.
    compact_text = re.sub(r"[^a-z0-9]", "", message_text.lower())
    local_tokens = [
        token.lower() for token in re.findall(r"[A-Za-z][A-Za-z0-9.-]{4,}", local_part)
        if token.lower() not in _GENERIC_SENDER_WORDS
        and not any(word in token.lower() for word in ("noreply", "customer", "service", "support", "official", "notify", "alert", "account"))
    ]
    return any(token in compact_text and token not in domain_compact for token in local_tokens)


def _sender_domain_consistent(sender: str, sender_domain: str) -> bool:
    display_name, address = parseaddr(str(sender or ""))
    registrable = _registrable_domain(sender_domain)
    domain_compact = re.sub(r"[^a-z0-9]", "", registrable)
    local_part = address.rsplit("@", 1)[0].lower() if "@" in address else ""
    claims = [
        token.lower() for token in re.findall(r"[A-Za-z][A-Za-z0-9.-]{2,}", display_name)
        if token.lower() not in _GENERIC_SENDER_WORDS
    ]
    claims.extend(
        token.lower() for token in re.findall(r"[A-Za-z][A-Za-z0-9.-]{4,}", local_part)
        if token.lower() not in _GENERIC_SENDER_WORDS
        and not any(word in token.lower() for word in ("noreply", "customer", "service", "support", "official", "notify", "alert", "account"))
    )
    return any(claim in domain_compact for claim in claims)


def _authentication_state(raw_email: bytes | bytearray | None, sender_domain: str) -> str:
    if not isinstance(raw_email, (bytes, bytearray)) or not raw_email:
        return "missing"
    try:
        message = BytesParser(policy=policy.default).parsebytes(bytes(raw_email), headersonly=True)
    except Exception:
        return "unavailable"
    headers = message.get_all("Authentication-Results", [])
    if not headers:
        return "missing"
    text = " ".join(str(value) for value in headers).lower()
    statuses = {name.lower(): result.lower() for name, result in _AUTH_STATUS_RE.findall(text)}
    explicit_fail = any(value in {"fail", "softfail", "permerror", "temperror", "policy"} for value in statuses.values())
    aligned_from = re.search(r"\bheader\.from\s*=\s*([a-z0-9.-]+)", text)
    from_aligned = bool(aligned_from and sender_domain and (
        aligned_from.group(1) == sender_domain or aligned_from.group(1).endswith("." + sender_domain)
    ))
    positive = statuses.get("dmarc") == "pass" and from_aligned
    if not positive:
        for mechanism, domain_key in (("spf", "smtp.mailfrom"), ("dkim", "header.d")):
            if statuses.get(mechanism) != "pass":
                continue
            found = re.search(rf"\b{re.escape(domain_key)}\s*=\s*([a-z0-9.-]+)", text)
            if found and sender_domain and (
                found.group(1) == sender_domain or found.group(1).endswith("." + sender_domain)
            ):
                positive = True
                break
    if explicit_fail and not positive:
        return "fail"
    return "aligned_pass" if positive else "unverified"


def has_transaction_context(subject: str, body: str) -> bool:
    """Require a financial context, a transaction event, and a concrete detail."""
    text = f"{subject or ''}\n{body or ''}"
    return bool(
        _FINANCIAL_CONTEXT.search(text)
        and _TRANSACTION_EVENT.search(text)
        and _TRANSACTION_DETAIL.search(text)
    )


def assess_transaction_review(
    *,
    subject: str,
    body: str,
    sender: str,
    decision_score: float,
    threshold: float,
    raw_email: bytes | bytearray | None = None,
    analyzer_score: float | None = None,
    analyzer_level: str = "unknown",
) -> dict:
    """Return a Review-only recommendation; never return a Legitimate verdict."""
    result = {"review": False, "reason": "", "authentication": "missing", "sender_domain": ""}
    text = f"{subject or ''}\n{body or ''}"
    if not has_transaction_context(subject, body):
        result["reason"] = "No multi-signal transaction context"
        return result

    sender_domain = _email_domain(sender)
    result["sender_domain"] = sender_domain
    if not sender_domain:
        result["reason"] = "No parsed sender email domain; display name is insufficient"
        return result

    if _sender_identity_mismatch(sender, sender_domain, text):
        result["reason"] = "Sender identity claim does not align with the sender domain"
        return result
    if not _sender_domain_consistent(sender, sender_domain):
        result["reason"] = "No sender identity/domain consistency evidence"
        return result

    hosts = [_host(url) for url in _URL_RE.findall(text)]
    hosts = [host for host in hosts if host]
    if any(not _aligned(host, sender_domain) for host in hosts):
        result["reason"] = "Message URL domain does not align with sender domain"
        return result

    authentication = _authentication_state(raw_email, sender_domain)
    result["authentication"] = authentication
    if authentication in {"fail", "unverified"}:
        result["reason"] = "Available authentication evidence is failing or unaligned"
        return result

    if _SENSITIVE_REQUEST.search(text) or _THREATENING_VERIFY.search(text):
        result["reason"] = "Credential request or threatening verification language"
        return result
    if _SUSPICIOUS_ACTION_FLOW.search(text):
        result["reason"] = "Transaction message contains an action or verification flow"
        return result

    if (isinstance(analyzer_score, (int, float)) and analyzer_score >= 5) or str(analyzer_level).lower() in {"high", "critical"}:
        result["reason"] = "High independent analyzer risk"
        return result

    margin = float(decision_score) - float(threshold)
    if margin > MAX_REVIEWABLE_PHISHING_MARGIN:
        result["reason"] = "Phishing model margin is strong"
        return result

    result["review"] = True
    auth_reason = (
        "aligned authentication evidence present"
        if authentication == "aligned_pass"
        else "authentication headers missing"
        if authentication == "missing"
        else "authentication evidence is unverified"
    )
    result["reason"] = (
        "Transaction-context email with sender-domain consistency; original model warning is retained "
        + auth_reason
        + "; routed to Review, not Safe"
    )
    return result
