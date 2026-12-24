
"""
SMARTMAIL POC6: EMAIL FLOODING DETECTION

Purpose:
- Detect unusually high email volume from a sender.
- Identify repeated or similar email content.
- Report potential flooding with reasons and risk levels.
- Optionally identify senders absent from a supplied contact list.
- Never move, delete, or send real emails.

Performance:
- Pre-normalize email subjects and bodies.
- Use a sliding time window for sender volume.
- Reuse normalized content during similarity comparisons.

Safety:
- Built-in samples are synthetic.
- No Gmail access or email modification.
"""

import json
import re
import argparse

from collections import defaultdict
from datetime import datetime, timedelta
from difflib import SequenceMatcher
from pathlib import Path


# ---------------- CONFIGURATION ----------------

TIME_WINDOW_MINUTES = 10
MIN_EMAILS_FROM_SENDER = 5
MIN_SIMILAR_EMAILS = 3
SIMILARITY_THRESHOLD = 0.80


# ---------------- NORMALIZATION ----------------

def normalize_text(value):
    """Normalize text for comparison without removing its meaning."""

    value = str(value or "").lower()

    value = re.sub(
        r"https?://\S+|www\.\S+",
        " URL ",
        value,
    )

    value = re.sub(
        r"\b[\w.+-]+@[\w.-]+\.[a-z]{2,}\b",
        " EMAIL ",
        value,
    )

    value = re.sub(r"\s+", " ", value)

    return value.strip()


def normalize_subject(subject):
    """Ignore common reply and forward prefixes."""

    subject = normalize_text(subject)

    while True:

        previous = subject

        subject = re.sub(
            r"^(re|fw|fwd)\s*:\s*",
            "",
            subject,
        )

        if subject == previous:
            break

    return subject


def similarity(text_a, text_b):
    """Return similarity between two normalized strings."""

    if not text_a or not text_b:
        return 0.0

    return SequenceMatcher(
        None,
        text_a,
        text_b,
    ).ratio()


# ---------------- INPUT VALIDATION ----------------

def parse_timestamp(value):
    """Accept datetime objects or ISO-format timestamps."""

    if isinstance(value, datetime):
        return value

    if not value:
        raise ValueError(
            "Email is missing its timestamp."
        )

    try:

        return datetime.fromisoformat(
            str(value).replace("Z", "+00:00")
        )

    except ValueError as error:

        raise ValueError(
            f"Invalid email timestamp: {value}"
        ) from error


def prepare_emails(emails):
    """Validate and standardize email records."""

    if not isinstance(emails, list):

        raise ValueError(
            "Emails must be provided as a list."
        )

    prepared = []
    seen_ids = set()

    for index, item in enumerate(emails, start=1):

        if not isinstance(item, dict):

            raise ValueError(
                f"Email record {index} must be an object."
            )

        sender = str(
            item.get("sender", "")
        ).strip()

        subject = str(
            item.get("subject", "")
        ).strip()

        body = str(
            item.get("body", "")
        ).strip()

        email_id = str(
            item.get("id", index)
        ).strip()

        if not sender:

            raise ValueError(
                f"Email record {index} has no sender."
            )

        if not email_id:

            raise ValueError(
                f"Email record {index} has no ID."
            )

        if email_id in seen_ids:

            raise ValueError(
                f"Duplicate email ID detected: {email_id}"
            )

        seen_ids.add(email_id)

        timestamp = parse_timestamp(
            item.get("timestamp")
        )

        prepared.append({

            "id": email_id,

            "sender": sender,

            "sender_key": sender.casefold(),

            "subject": subject,

            "body": body,

            "normalized_subject": normalize_subject(
                subject
            ),

            "normalized_body": normalize_text(
                body
            ),

            "timestamp": timestamp,

        })

    # Prevent comparisons between naive and aware timestamps.

    awareness = {

        email["timestamp"].utcoffset() is not None

        for email in prepared

    }

    if len(awareness) > 1:

        raise ValueError(
            "Email timestamps must consistently use either "
            "timezone-aware or timezone-naive values."
        )

    return prepared


def prepare_known_senders(known_senders):
    """
    Normalize an optional contact list.

    Unknown sender information is supplementary.
    It does not independently increase the risk score.
    """

    if known_senders is None:
        return None

    if not isinstance(known_senders, list):

        raise ValueError(
            "Known senders must be provided as a list."
        )

    return {

        str(sender).strip().casefold()

        for sender in known_senders

        if str(sender).strip()

    }


# ---------------- FLOODING ANALYSIS ----------------

def analyze_email_flooding(
    emails,
    known_senders=None,
):
    """
    Analyse email flooding patterns.

    Original thresholds and risk scoring are preserved.

    Risk scoring:
    - Volume threshold: +35
    - Similarity threshold: +45
    - Both conditions: +20
    """

    emails = prepare_emails(emails)

    known_senders = prepare_known_senders(
        known_senders
    )

    by_sender = defaultdict(list)

    for email in emails:

        by_sender[email["sender_key"]].append(
            email
        )

    results = {}

    window_duration = timedelta(
        minutes=TIME_WINDOW_MINUTES
    )

    for sender_key, messages in by_sender.items():

        messages.sort(
            key=lambda item: item["timestamp"]
        )

        window_start_index = 0

        for current_index, current in enumerate(messages):

            current_timestamp = current["timestamp"]

            window_start = (
                current_timestamp - window_duration
            )

            # Remove messages outside the rolling window.

            while (
                window_start_index <= current_index
                and messages[window_start_index]["timestamp"]
                < window_start
            ):

                window_start_index += 1

            window_messages = messages[
                window_start_index:current_index + 1
            ]

            similar_messages = []

            current_subject = current[
                "normalized_subject"
            ]

            current_body = current[
                "normalized_body"
            ]

            # Compare against messages in the current window.

            for candidate in window_messages:

                # Preserve self-inclusion in the similarity count.

                if candidate is current:

                    similar_messages.append(candidate)

                    continue

                candidate_subject = candidate[
                    "normalized_subject"
                ]

                candidate_body = candidate[
                    "normalized_body"
                ]

                same_subject = (

                    bool(current_subject)

                    and bool(candidate_subject)

                    and similarity(
                        current_subject,
                        candidate_subject,
                    ) >= SIMILARITY_THRESHOLD

                )

                same_body = (

                    bool(current_body)

                    and bool(candidate_body)

                    and similarity(
                        current_body,
                        candidate_body,
                    ) >= SIMILARITY_THRESHOLD

                )

                if same_subject or same_body:

                    similar_messages.append(candidate)

            volume_count = len(window_messages)

            repeated_count = len(similar_messages)

            reasons = []

            risk_score = 0

            # Original volume rule.

            if volume_count >= MIN_EMAILS_FROM_SENDER:

                reasons.append(

                    f"{volume_count} emails from this sender "
                    f"within {TIME_WINDOW_MINUTES} minutes"

                )

                risk_score += 35

            # Original similarity rule.

            if repeated_count >= MIN_SIMILAR_EMAILS:

                reasons.append(

                    f"{repeated_count} emails have similar subjects "
                    "or message bodies"

                )

                risk_score += 45

            # Original combined rule.

            if (

                volume_count >= MIN_EMAILS_FROM_SENDER

                and repeated_count >= MIN_SIMILAR_EMAILS

            ):

                risk_score += 20

            risk_score = min(
                risk_score,
                100,
            )

            # Unknown sender is informational only.
            # It does not change the original scoring rules.

            if known_senders is None:

                sender_status = "NOT_CHECKED"

            elif sender_key not in known_senders:

                sender_status = "UNKNOWN"

                reasons.append(
                    "Sender is not present in the supplied contact list"
                )

            else:

                sender_status = "KNOWN"

            # Original risk classification.

            if risk_score >= 80:

                risk_level = "HIGH"

                classification = "SUSPICIOUS FLOODING"

            elif risk_score >= 35:

                risk_level = "MEDIUM"

                classification = "POSSIBLE FLOODING"

            else:

                risk_level = "LOW"

                classification = (
                    "NO FLOODING PATTERN DETECTED"
                )

            if not reasons:

                reasons.append(
                    "No configured flooding pattern detected"
                )

            results[current["id"]] = {

                "id": current["id"],

                "sender": current["sender"],

                "sender_status": sender_status,

                "subject": current["subject"],

                "timestamp": current_timestamp.isoformat(),

                "emails_in_window": volume_count,

                "similar_emails_in_window": repeated_count,

                "risk_score": risk_score,

                "risk_level": risk_level,

                "classification": classification,

                "reasons": reasons,

                "action": (
                    "REPORT ONLY - NO EMAIL WAS MOVED"
                ),

            }

    return sorted(
        results.values(),
        key=lambda item: item["id"],
    )


# ---------------- REPORTING ----------------

def print_report(results):

    print("\n" + "=" * 72)

    print(
        "SMARTMAIL POC6 - EMAIL FLOODING DETECTION"
    )

    print("=" * 72)

    if not results:

        print("No email records were supplied.")

        return

    for result in results:

        print(f"\nEmail ID: {result['id']}")

        print(f"Sender: {result['sender']}")

        print(
            f"Sender status: {result['sender_status']}"
        )

        print(
            f"Subject: {result['subject']}"
        )

        print(
            f"Timestamp: {result['timestamp']}"
        )

        print(
            f"Emails in time window: "
            f"{result['emails_in_window']}"
        )

        print(
            "Similar emails in time window: "
            f"{result['similar_emails_in_window']}"
        )

        print(
            f"Risk: {result['risk_level']} "
            f"({result['risk_score']}/100)"
        )

        print(
            f"Result: {result['classification']}"
        )

        for reason in result["reasons"]:

            print(f"  - {reason}")

        print(
            f"Action: {result['action']}"
        )

    high = sum(

        result["risk_level"] == "HIGH"

        for result in results

    )

    medium = sum(

        result["risk_level"] == "MEDIUM"

        for result in results

    )

    low = sum(

        result["risk_level"] == "LOW"

        for result in results

    )

    print("\n" + "-" * 72)

    print(
        f"Emails analysed: {len(results)}"
    )

    print(
        f"High risk: {high}"
    )

    print(
        f"Medium risk: {medium}"
    )

    print(
        f"Low risk: {low}"
    )

    print(
        "Safety: Detection only; "
        "no email was moved, deleted, or sent."
    )

    print("=" * 72)


# ---------------- SYNTHETIC TEST DATA ----------------

def make_sample_emails():
    """Generate synthetic test messages only."""

    start = datetime(
        2026, 10, 19, 10, 0, 0
    )

    samples = []

    # Six repeated promotional emails.
    # First message: 10:00
    # Last message: 10:05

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

                start + timedelta(
                    minutes=number - 1
                )

            ).isoformat(),

        })

    # Three legitimate college emails.

    samples.extend([

        {

            "id": "college-1",

            "sender": "college@example.test",

            "subject": "Assignment submission date",

            "body": (
                "Please submit your assignment by Friday."
            ),

            "timestamp": start.isoformat(),

        },

        {

            "id": "college-2",

            "sender": "college@example.test",

            "subject": "Class timetable",

            "body": (
                "The updated timetable is now available."
            ),

            "timestamp": (
                start + timedelta(minutes=3)
            ).isoformat(),

        },

        {

            "id": "college-3",

            "sender": "college@example.test",

            "subject": "Examination room details",

            "body": (
                "Please check your examination room details."
            ),

            "timestamp": (
                start + timedelta(minutes=4)
            ).isoformat(),

        },

    ])

    return samples


def make_sample_known_senders():
    """Synthetic contact list for the built-in test."""

    return [
        "college@example.test"
    ]


# ---------------- COMMAND-LINE EXECUTION ----------------

def main():

    parser = argparse.ArgumentParser(

        description=(
            "Analyse email flooding patterns "
            "using synthetic or supplied JSON records."
        )

    )

    parser.add_argument(

        "--input",

        help=(
            "Path to a JSON file containing "
            "an array of email records."
        ),

    )

    parser.add_argument(

        "--known-senders",

        help=(
            "Optional JSON file containing "
            "an array of known sender addresses."
        ),

    )

    parser.add_argument(

        "--output",

        default="poc6_flooding_report.json",

        help="Where to save the JSON report.",

    )

    args = parser.parse_args()

    try:

        if args.input:

            input_path = Path(args.input)

            with input_path.open(
                "r",
                encoding="utf-8",
            ) as file:

                emails = json.load(file)

            if not isinstance(emails, list):

                raise ValueError(
                    "The JSON input must contain "
                    "an array of emails."
                )

            print(
                "Running supplied JSON test data."
            )

            known_senders = None

        else:

            print(
                "Running synthetic sample tests. "
                "No real Gmail messages are accessed."
            )

            emails = make_sample_emails()

            known_senders = make_sample_known_senders()

        # Optional contact list for custom test data.

        if args.known_senders:

            known_path = Path(
                args.known_senders
            )

            with known_path.open(
                "r",
                encoding="utf-8",
            ) as file:

                known_senders = json.load(file)

        results = analyze_email_flooding(

            emails,

            known_senders=known_senders,

        )

        print_report(results)

        output_path = Path(
            args.output
        )

        with output_path.open(
            "w",
            encoding="utf-8",
        ) as file:

            json.dump(

                results,

                file,

                indent=2,

                ensure_ascii=False,

            )

        print(
            f"\nReport saved to: {output_path.resolve()}"
        )

    except (
        OSError,
        ValueError,
        json.JSONDecodeError,
    ) as error:

        print(
            f"\nError: {error}"
        )

        raise SystemExit(1)


if __name__ == "__main__":

    main()
