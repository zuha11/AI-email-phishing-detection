
"""
SMARTMAIL POC6: EMAIL FLOODING DETECTION

Purpose:
- Detect unusually high email volume from a sender.
- Identify repeated or similar email content.
- Report potential flooding with reasons and risk levels.
- Never move, delete, or send real emails.

This version accepts email records from a list, JSON file, or the local
backend API. It does not connect to Gmail or change mailbox contents.
"""

import json
import re
import argparse
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from difflib import SequenceMatcher
from email.utils import getaddresses
from pathlib import Path


# ---------------- CONFIGURATION ----------------

TIME_WINDOW_MINUTES = 10
MIN_EMAILS_FROM_SENDER = 5
MIN_SIMILAR_EMAILS = 3
SIMILARITY_THRESHOLD = 0.80
_MAILBOX_ADDRESS_RE = re.compile(
    r"^[A-Z0-9.!#$%&'*+/=?^_{}|~-]+@"
    r"[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?"
    r"(?:\.[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?)+$",
    re.IGNORECASE,
)

# These are starting thresholds, not scientifically validated values.
# We'll tune them using representative legitimate and flooding emails.


# ---------------- NORMALIZATION ----------------

def normalize_text(value):
    """Normalize text for comparison without removing its meaning."""
    value = str(value or "").lower()
    value = re.sub(r"https?://\S+|www\.\S+", " URL ", value)
    value = re.sub(r"\b[\w.+-]+@[\w.-]+\.[a-z]{2,}\b", " EMAIL ", value)
    value = re.sub(r"\s+", " ", value)
    return value.strip()


def normalize_subject(subject):
    """Ignore common reply/forward prefixes."""
    subject = normalize_text(subject)

    while True:
        previous = subject
        subject = re.sub(r"^(re|fw|fwd)\s*:\s*", "", subject)
        if subject == previous:
            break

    return subject


def normalize_sender_address(sender):
    """Extract one mailbox address and normalize it for sender grouping."""
    if not isinstance(sender, str) or not sender.strip():
        raise ValueError("Email sender must be a non-empty mailbox address or From header.")

    parsed = getaddresses([sender])
    if len(parsed) != 1:
        raise ValueError("Email sender must contain exactly one mailbox address.")
    _display_name, address = parsed[0]
    address = address.strip()
    if not _MAILBOX_ADDRESS_RE.fullmatch(address):
        raise ValueError("Email sender does not contain a valid mailbox address.")
    local, domain = address.rsplit("@", 1)
    if local.startswith(".") or local.endswith(".") or ".." in local:
        raise ValueError("Email sender does not contain a valid mailbox address.")
    # Domain names are case-insensitive; preserve local-part case for display,
    # but mailbox providers are commonly case-insensitive. Group using casefold.
    return f"{local}@{domain}".casefold()


def similarity(text_a, text_b):
    """Return a similarity value from 0 to 1."""
    a = normalize_text(text_a)
    b = normalize_text(text_b)

    if not a or not b:
        return 0.0

    return SequenceMatcher(None, a, b).ratio()


_MEANINGFUL_STOP_WORDS = {
    "a", "an", "and", "are", "as", "at", "be", "been", "by", "dear",
    "for", "from", "hi", "hello", "in", "is", "it", "kindly", "of",
    "on", "or", "our", "please", "regards", "thank", "thanks", "the",
    "this", "to", "we", "will", "with", "you", "your",
}
_CURRENCY_AMOUNT_RE = re.compile(
    r"(?:\b(?:INR|USD|EUR|GBP|CAD|AUD|JPY|Rs\.?|Rupees?)\s*|[₹$€£])"
    r"\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)",
    re.IGNORECASE,
)
_EVENT_FIELD_RE = re.compile(
    r"\b(?P<field>reference(?:\s*(?:no|number|id))?|ref(?:\s*(?:no|number|id))?|"
    r"transaction\s*(?:reference|ref|id|number|no)|payment\s*(?:id|reference|ref|number|no)|"
    r"order\s*(?:id|reference|ref|number|no)|invoice\s*(?:id|number|no)|"
    r"tracking\s*(?:id|number|no)|case\s*(?:id|number|no)|"
    r"(?:one[- ]time|verification|security|auth(?:entication)?)\s*(?:code|passcode|token)|"
    r"otp)\b\s*(?:is|:|#|no\.?|number)?\s*[-:=#]?\s*"
    r"(?P<value>[A-Z0-9][A-Z0-9./_-]{2,})",
    re.IGNORECASE,
)
_ACCOUNT_TAIL_RE = re.compile(
    r"\b(?:account|card)\b[^\r\n]{0,30}?(?:[x*]{2,}[- ]*)?([0-9]{3,8})\b",
    re.IGNORECASE,
)
_PAYEE_FIELD_RE = re.compile(
    r"\b(?:recipient|beneficiary|payee|merchant)\s*[:=]?\s*"
    r"([^,.;\r\n]{2,50})|"
    r"\bto\s+([^,.;\r\n]{2,50}?)\s+with\s+(?:[A-Z0-9 -]{0,20})"
    r"(?:ref(?:erence)?|transaction|payment|order)\b",
    re.IGNORECASE,
)
_TOKEN_RE = re.compile(r"[a-z0-9]+", re.IGNORECASE)
_CONTEXTUAL_VALUE_FIELD_RE = re.compile(
    r"(?i)\b(?P<field>amount|seller|merchant)\b\s*(?:is|:|=|#)?\s*"
    r"(?P<value>[A-Z0-9][A-Z0-9 ._/-]{0,35}?)(?=\s*(?:[,;.!?]|\b(?:reference|ref|transaction|receipt)\b|$))"
)


def _event_detail_values(body):
    """Return generic, non-brand-specific values that distinguish events.

    The values are used only to decide whether two messages are meaningfully
    alike. They are not returned in API output or logs.
    """
    text = str(body or "")
    details = {}
    amounts = _CURRENCY_AMOUNT_RE.findall(text)
    if amounts:
        details["amounts"] = tuple(value.replace(",", "") for value in amounts)

    field_values = {}
    for match in _EVENT_FIELD_RE.finditer(text):
        field = re.sub(r"\s+", "_", match.group("field").casefold())
        field_values.setdefault(field, []).append(match.group("value").casefold())
    for field, values in field_values.items():
        details[field] = tuple(values)

    for match in _CONTEXTUAL_VALUE_FIELD_RE.finditer(text):
        field = match.group("field").casefold()
        value = re.sub(r"\s+", " ", match.group("value")).strip().casefold()
        if value:
            details.setdefault(field, tuple())
            details[field] = details[field] + (value,)

    account_tails = _ACCOUNT_TAIL_RE.findall(text)
    if account_tails:
        details["account_tail"] = tuple(account_tails)
    payees = []
    for match in _PAYEE_FIELD_RE.finditer(text):
        value = (match.group(1) or match.group(2) or "").strip().casefold()
        if value:
            payees.append(value)
    if payees:
        details["payee"] = tuple(payees)
    return details


def _has_distinct_event_details(body_a, body_b):
    """Recognize separate transaction/security events without exempting them.

    Distinct event fields suppress only the repetition contribution. Sender
    volume remains in the score, and the extreme-volume contribution remains
    available for unusually large bursts.
    """
    details_a = _event_detail_values(body_a)
    details_b = _event_detail_values(body_b)
    common_fields = set(details_a) & set(details_b)
    if not common_fields:
        return False

    # Different one-time/security codes identify separate delivery events.
    code_fields = {field for field in common_fields if any(
        label in field for label in ("code", "passcode", "token", "otp")
    )}
    if any(details_a[field] != details_b[field] for field in code_fields):
        return True

    # Multiple differing event fields are stronger evidence of separate
    # transactions than a repeated template alone. A single changing campaign
    # or tracking ID is deliberately insufficient.
    changed_fields = [
        field for field in common_fields if details_a[field] != details_b[field]
    ]
    return len(changed_fields) >= 2


def _meaningful_body_similarity(body_a, body_b):
    """Compare informative body tokens after removing quoted/footer material.

    This is a small deterministic lexical measure, not a semantic or threat
    classifier. Structured distinct event details are checked separately.
    """
    clean_a = _body_for_comparison(body_a)
    clean_b = _body_for_comparison(body_b)
    tokens_a = {
        token.casefold() for token in _TOKEN_RE.findall(normalize_text(clean_a))
        if len(token) > 2 and token.casefold() not in _MEANINGFUL_STOP_WORDS
    }
    tokens_b = {
        token.casefold() for token in _TOKEN_RE.findall(normalize_text(clean_b))
        if len(token) > 2 and token.casefold() not in _MEANINGFUL_STOP_WORDS
    }
    if not tokens_a or not tokens_b:
        return 0.0
    union = tokens_a | tokens_b
    return len(tokens_a & tokens_b) / len(union) if union else 0.0


# Candidate 3 compares message purpose rather than repeated legal boilerplate,
# disclaimers, signatures, or quoted history. These are generic structural
# markers; no sender, brand, domain, subject, or record exception is used.
_QUOTE_START_RE = re.compile(
    r"(?im)^\s*(?:-{2,}\s*original message\s*-{2,}|"
    r"begin forwarded message:|on .{1,180} wrote:|"
    r"from:\s*[^\r\n]+\r?\n(?:sent:|date:|to:|subject:)\s*)"
)
_QUOTE_LINE_RE = re.compile(r"(?m)^\s*>.*(?:\r?\n|$)")
_BOILERPLATE_RE = re.compile(
    r"(?i)\b(?:confidentiality notice|this email and any attachments|"
    r"(?:only|solely) for (?:the )?intended recipient|"
    r"if you are not (?:the )?intended recipient|"
    r"unauthori[sz]ed (?:use|access|disclosure)(?:\s+or\s+(?:use|access|disclosure))* is prohibited|"
    r"views expressed (?:are|do) not necessarily|"
    r"(?:virus(?:es)?|malware) (?:have been )?(?:checked|scanned)|"
    r"please consider the environment|think before you print)\b"
)
_FOOTER_START_RE = re.compile(
    r"(?im)^\s*(?:this message is confidential|confidentiality notice|"
    r"disclaimer\s*:|unsubscribe\s*:|manage your preferences\s*:|"
    r"please do not reply to this email\s*[.!]?)\s*$"
)
_EVENT_ACTION_RE = re.compile(
    r"(?i)\b(?P<object>[a-z0-9][a-z0-9 &/'._-]{0,55}?)\s+"
    r"(?:has\s+been\s+|was\s+|were\s+|is\s+|are\s+)?"
    r"(?P<action>created|added|updated|changed|linked|removed|enabled|disabled|"
    r"registered|activated|verified|completed|cancelled|canceled|reversed|"
    r"submitted|approved|declined|failed|delivered|processed)\b"
)
_EVENT_OBJECT_STOP_WORDS = _MEANINGFUL_STOP_WORDS | {
    "account", "email", "message", "notification", "service", "status",
    "successfully", "your", "was", "were", "has", "been", "is", "are",
}


def _body_for_comparison(body, normalize_event_values=True):
    """Return unquoted message text with recognizable boilerplate removed.

    If repeated content is only a legal footer, it contributes no repeated
    content evidence. The original volume signal remains available.
    """
    text = str(body or "")
    quote = _QUOTE_START_RE.search(text)
    if quote:
        text = text[:quote.start()]
    text = _QUOTE_LINE_RE.sub(" ", text)
    paragraphs = re.split(r"(?:\r?\n\s*\r?\n)+|(?<=[.!?])\s+", text)
    retained = []
    for paragraph in paragraphs:
        paragraph = paragraph.strip()
        if not paragraph:
            continue
        if _FOOTER_START_RE.match(paragraph):
            break
        if _BOILERPLATE_RE.search(paragraph):
            continue
        retained.append(paragraph)
    text = " ".join(retained).strip()
    # Per-message reference values distinguish transactions, but should not
    # hide that the same substantive notification template is being repeated.
    # Preserve the field name so different event types remain distinguishable.
    if normalize_event_values:
        text = _EVENT_FIELD_RE.sub(
            lambda match: f"{match.group('field')} EVENT_VALUE", text
        )
    return text


def _event_action_signatures(body):
    """Extract generic object/action pairs for distinct service events.

    Signatures are used only to avoid equating different event types. They do
    not suppress sender-volume scoring and do not label the message purpose.
    """
    signatures = set()
    for sentence in re.split(r"[\r\n.!?;]+", _body_for_comparison(body)):
        for match in _EVENT_ACTION_RE.finditer(sentence):
            words = [token.casefold() for token in _TOKEN_RE.findall(match.group("object"))]
            words = [word for word in words if word not in _EVENT_OBJECT_STOP_WORDS]
            if words:
                signatures.add((" ".join(words[-5:]), match.group("action").casefold()))
    return signatures


def _messages_meaningfully_similar(current, candidate):
    """Determine repetition while avoiding subject-only/template inflation."""
    if current["id"] == candidate["id"]:
        return True

    body_a = current["body"]
    body_b = candidate["body"]
    if body_a and body_b:
        # Remove quotes and boilerplate before checking structured values so
        # quoted history cannot create false distinct-event evidence. Keep
        # live reference values for that check, then normalize them for text
        # similarity so a changing reference alone does not hide repetition.
        event_body_a = _body_for_comparison(body_a, normalize_event_values=False)
        event_body_b = _body_for_comparison(body_b, normalize_event_values=False)
        if _has_distinct_event_details(event_body_a, event_body_b):
            return False
        events_a = _event_action_signatures(body_a)
        events_b = _event_action_signatures(body_b)
        if events_a and events_b and events_a.isdisjoint(events_b):
            return False
        # When both bodies contain material content, a matching subject alone
        # is insufficient. Body overlap must survive stop-word discounting.
        clean_a = _body_for_comparison(body_a)
        clean_b = _body_for_comparison(body_b)
        if clean_a and clean_b:
            return _meaningful_body_similarity(clean_a, clean_b) >= SIMILARITY_THRESHOLD
        # Do not let identical disclaimers or quoted-only bodies fall back to
        # a repeated subject. Sender volume still contributes as before.
        return False

    subject_a = normalize_subject(current["subject"])
    subject_b = normalize_subject(candidate["subject"])
    if subject_a and subject_b:
        return similarity(subject_a, subject_b) >= SIMILARITY_THRESHOLD
    return False


_REPLY_PREFIX_RE = re.compile(r"^\s*re(?:\s*\[\d+\])?\s*:\s*", re.IGNORECASE)


def _is_reply_subject(subject):
    """Return whether the original subject explicitly marks a reply thread."""
    return bool(_REPLY_PREFIX_RE.match(str(subject or "")))


# ---------------- INPUT VALIDATION ----------------

def parse_timestamp(value):
    """Parse an explicit-zone timestamp and return it normalized to UTC."""
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        timestamp_text = value.strip()
        if timestamp_text.endswith(("Z", "z")):
            timestamp_text = timestamp_text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(timestamp_text)
        except ValueError as exc:
            raise ValueError("Email timestamp must be valid ISO 8601 text.") from exc
    else:
        raise ValueError("Email timestamp is required and must be an ISO 8601 value.")

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("Email timestamp must include a timezone offset (use Z for UTC).")
    return parsed.astimezone(timezone.utc)


def prepare_emails(emails):
    """Validate and standardize email records."""
    if not isinstance(emails, list):
        raise ValueError("Emails must be a list of email records.")

    prepared = []
    seen_ids = set()

    for index, item in enumerate(emails, start=1):
        if not isinstance(item, dict):
            raise ValueError(f"Email record {index} must be an object.")

        raw_sender = item.get("sender")
        sender = raw_sender.strip() if isinstance(raw_sender, str) else ""
        if not sender:
            raise ValueError(f"Email record {index} has no valid sender.")
        sender_address = normalize_sender_address(sender)

        raw_subject = item.get("subject", "")
        raw_body = item.get("body", "")
        if raw_subject is None:
            raw_subject = ""
        if raw_body is None:
            raw_body = ""
        if not isinstance(raw_subject, str):
            raise ValueError(f"Email record {index} subject must be text.")
        if not isinstance(raw_body, str):
            raise ValueError(f"Email record {index} body must be text.")
        subject = raw_subject.strip()
        body = raw_body.strip()

        if "id" in item:
            raw_id = item["id"]
            if isinstance(raw_id, bool) or not isinstance(raw_id, (str, int)):
                raise ValueError(f"Email record {index} ID must be a non-empty string or integer.")
            if isinstance(raw_id, int) and raw_id <= 0:
                raise ValueError(f"Email record {index} ID must be positive.")
            email_id = str(raw_id).strip()
        else:
            # Keep the existing UI contract, which omits IDs in pasted JSON.
            email_id = str(index)
        if not email_id:
            raise ValueError(f"Email record {index} has an empty ID.")
        if email_id in seen_ids:
            raise ValueError(f"Duplicate email ID {email_id!r} at record {index}.")
        seen_ids.add(email_id)

        prepared.append({
            "id": email_id,
            "sender": sender,
            "sender_address": sender_address,
            "sender_key": sender_address,
            "subject": subject,
            "body": body,
            "timestamp": parse_timestamp(item.get("timestamp")),
        })

    return prepared


# ---------------- FLOODING ANALYSIS ----------------

def analyze_email_flooding(emails):
    """
    Analyse a batch of emails.

    A sender's volume is evaluated within a rolling time window.
    Similarity is evaluated against other messages from that sender.

    High volume alone does not automatically establish that email is spam.
    """

    emails = prepare_emails(emails)
    by_sender = defaultdict(list)

    for email in emails:
        by_sender[email["sender_key"]].append(email)

    results = {}

    for sender_key, messages in by_sender.items():
        messages.sort(key=lambda item: item["timestamp"])

        for current in messages:
            window_start = current["timestamp"] - timedelta(
                minutes=TIME_WINDOW_MINUTES
            )

            window_messages = [
                message for message in messages
                if window_start <= message["timestamp"] <= current["timestamp"]
            ]

            similar_messages = []
            distinct_event_peers = 0

            for candidate in window_messages:
                # Meaningful similarity uses body evidence when available,
                # with subject-only fallback for messages lacking bodies.
                if _messages_meaningfully_similar(current, candidate):
                    similar_messages.append(candidate)
                elif (
                    candidate["id"] != current["id"]
                    and _has_distinct_event_details(current["body"], candidate["body"])
                ):
                    distinct_event_peers += 1

            volume_count = len(window_messages)
            repeated_count = len(similar_messages)

            # A reply-marked thread with at least three messages but no
            # substantively similar bodies is ordinary conversation evidence,
            # not volume-only flooding evidence. Repeated bodies still pass
            # the similarity path and are not suppressed by this safeguard.
            comparable_reply_count = sum(
                1 for message in window_messages
                if _is_reply_subject(message["subject"])
                and similarity(
                    normalize_subject(current["subject"]),
                    normalize_subject(message["subject"]),
                ) >= SIMILARITY_THRESHOLD
            )
            varied_reply_thread = (
                comparable_reply_count >= MIN_SIMILAR_EMAILS
                and repeated_count <= 1
            )

            reasons = []
            risk_score = 0
            volume_points = (
                35 if volume_count >= MIN_EMAILS_FROM_SENDER and not varied_reply_thread else 0
            )

            if volume_points:
                reasons.append(
                    f"{volume_count} emails from this sender "
                    f"within {TIME_WINDOW_MINUTES} minutes"
                )
                risk_score += volume_points
            elif varied_reply_thread and volume_count >= MIN_EMAILS_FROM_SENDER:
                reasons.append(
                    "varied reply-thread messages; volume alone not counted as repetition"
                )

            if repeated_count >= MIN_SIMILAR_EMAILS:
                reasons.append(
                    f"{repeated_count} emails have similar subjects "
                    "or message bodies"
                )
                risk_score += 45

            # Extra evidence when the sender sends many similar emails.
            if (
                volume_count >= MIN_EMAILS_FROM_SENDER
                and repeated_count >= MIN_SIMILAR_EMAILS
            ):
                risk_score += 20

            risk_score = min(risk_score, 100)

            if risk_score >= 80:
                risk_level = "HIGH"
                classification = "SUSPICIOUS FLOODING"
            elif risk_score >= 35:
                risk_level = "MEDIUM"
                classification = "POSSIBLE FLOODING"
            else:
                risk_level = "LOW"
                classification = "NO FLOODING PATTERN DETECTED"

            results[current["id"]] = {
                "id": current["id"],
                "sender": current["sender"],
                "subject": current["subject"],
                "timestamp": current["timestamp"].isoformat(),
                "emails_in_window": volume_count,
                "similar_emails_in_window": repeated_count,
                "risk_score": risk_score,
                "score_breakdown": {
                    "sender_volume": volume_points,
                    "meaningful_repetition": 45 if repeated_count >= MIN_SIMILAR_EMAILS else 0,
                    "combined_pattern": 20 if (
                        volume_points > 0
                        and repeated_count >= MIN_SIMILAR_EMAILS
                    ) else 0,
                    "distinct_event_burst": 0,
                    "extreme_volume": 0,
                },
                "distinct_event_peers": distinct_event_peers,
                "reply_thread_volume_suppressed": varied_reply_thread,
                "risk_level": risk_level,
                "classification": classification,
                "reasons": reasons or ["No configured flooding pattern detected"],
                "action": "REPORT ONLY - NO EMAIL WAS MOVED",
            }

    return sorted(results.values(), key=lambda item: item["id"])


# ---------------- REPORTING ----------------

def print_report(results):
    print("\n" + "=" * 72)
    print("SMARTMAIL POC6 - EMAIL FLOODING DETECTION")
    print("=" * 72)

    if not results:
        print("No email records were supplied.")
        return

    for result in results:
        print(f"\nEmail ID: {result['id']}")
        print(f"Sender: {result['sender']}")
        print(f"Subject: {result['subject']}")
        print(f"Timestamp: {result['timestamp']}")
        print(f"Emails in time window: {result['emails_in_window']}")
        print(
            "Similar emails in time window: "
            f"{result['similar_emails_in_window']}"
        )
        print(
            f"Risk: {result['risk_level']} "
            f"({result['risk_score']}/100)"
        )
        print(f"Result: {result['classification']}")

        for reason in result["reasons"]:
            print(f"  - {reason}")

        print(f"Action: {result['action']}")

    high = sum(r["risk_level"] == "HIGH" for r in results)
    medium = sum(r["risk_level"] == "MEDIUM" for r in results)
    low = sum(r["risk_level"] == "LOW" for r in results)

    print("\n" + "-" * 72)
    print(f"Emails analysed: {len(results)}")
    print(f"High risk: {high}")
    print(f"Medium risk: {medium}")
    print(f"Low risk: {low}")
    print("Safety: Detection only; no email was moved or deleted.")
    print("=" * 72)


# ---------------- SAMPLE TEST DATA ----------------

def make_sample_emails():
    """Create synthetic test messages; these are not real Gmail emails."""
    start = datetime(2026, 10, 19, 10, 0, 0, tzinfo=timezone.utc)
    samples = []

    # Repeated promotional emails from one sender.
    for number in range(1, 7):
        samples.append({
            "id": f"promo-{number}",
            "sender": "offers@example.test",
            "subject": "Special offer - limited time",
            "body": (
                "Visit our website for this special offer. "
                "This promotional message is for testing only."
            ),
            "timestamp": (
                start + timedelta(seconds=number * 60)
            ).isoformat(),
        })

    # Several legitimate college emails from the same sender.
    samples.extend([
        {
            "id": "college-1",
            "sender": "college@example.test",
            "subject": "Assignment submission date",
            "body": "Please submit your assignment by Friday.",
            "timestamp": start.isoformat(),
        },
        {
            "id": "college-2",
            "sender": "college@example.test",
            "subject": "Class timetable",
            "body": "The updated timetable is now available.",
            "timestamp": (start + timedelta(minutes=3)).isoformat(),
        },
        {
            "id": "college-3",
            "sender": "college@example.test",
            "subject": "Examination room details",
            "body": "Please check your examination room details.",
            "timestamp": (start + timedelta(minutes=4)).isoformat(),
        },
    ])

    return samples


def main():
    parser = argparse.ArgumentParser(
        description="Analyse email flooding patterns."
    )
    parser.add_argument(
        "--input",
        help="Path to a JSON file containing an array of email records."
    )
    parser.add_argument(
        "--output",
        default="poc6_flooding_report.json",
        help="Where to save the JSON report."
    )
    args = parser.parse_args()

    try:
        if args.input:
            input_path = Path(args.input)

            with input_path.open("r", encoding="utf-8") as file:
                emails = json.load(file)

            if not isinstance(emails, list):
                raise ValueError("The JSON input must contain an array of emails.")
        else:
            print("Running synthetic sample tests, not analysing real Gmail.")
            emails = make_sample_emails()

        results = analyze_email_flooding(emails)
        print_report(results)

        output_path = Path(args.output)
        with output_path.open("w", encoding="utf-8") as file:
            json.dump(results, file, indent=2, ensure_ascii=False)

        print(f"\nReport saved to: {output_path.resolve()}")

    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"\nError: {error}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
