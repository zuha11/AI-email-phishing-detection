"""Independent synthetic checks; separate from the preserved 20 cases."""

from datetime import datetime, timedelta, timezone

from candidate_impl import analyze_email_flooding


START = datetime(2026, 12, 23, 15, 0, tzinfo=timezone.utc)
WINDOWS = ("1m", "5m", "10m", "30m", "60m")


def _email(index, sender, *, seconds, subject=None, body=None, domain=None, security=None):
    row = {
        "id": f"iv-{index:04d}", "sender": sender,
        "subject": subject or f"Synthetic update {index}",
        "body": body if body is not None else f"Distinct generated event number {index}.",
        "timestamp": (START + timedelta(seconds=seconds)).isoformat(),
    }
    if domain is not None:
        row["organization_domain"] = domain
    if security is not None:
        row["security_classification"] = security
    return row


def _profiles(inbox=None, senders=None, domains=None):
    def expand(values):
        return {key: {"samples": [value] * 4} for key, value in values.items()}
    return {"inbox": expand(inbox or {}), "senders": {key: expand(value) for key, value in (senders or {}).items()},
            "domains": {key: expand(value) for key, value in (domains or {}).items()}}


CASES = []

# Expected outcomes are fixed from Candidate 4's existing rules before run.
emails = [_email(i, f"sender{i % 25}@unrelated.invalid", seconds=5 * i) for i in range(50)]
CASES.append(("IV-01", "Severe inbox-wide burst; 25 unrelated senders and varied content", emails, None, False, emails[-1]["id"], "HIGH"))

emails = [_email(i, "loop@service.invalid", seconds=2 * i, subject="Automated event", body="Repeated generated event.") for i in range(20)]
CASES.append(("IV-02", "Single-sender automated loop", emails, None, False, emails[-1]["id"], "HIGH"))

emails = [_email(i, f"user{i}@org.invalid", seconds=15 * i, domain="org.invalid") for i in range(40)]
baseline = _profiles(
    inbox={"1m": 4, "5m": 20, "10m": 40, "30m": 40, "60m": 40},
    domains={"org.invalid": {"1m": 1, "5m": 2, "10m": 3, "30m": 5, "60m": 8}},
)
CASES.append(("IV-03", "Severe trusted-domain concentration while inbox history is normal", emails, baseline, True, emails[-1]["id"], "HIGH"))

emails = [_email(i, f"coworker{i}@team.invalid", seconds=20 * i) for i in range(30)]
baseline = _profiles(inbox={"1m": 4, "5m": 15, "10m": 30, "30m": 30, "60m": 30})
CASES.append(("IV-04", "High-volume inbox activity matching verified historical baseline", emails, baseline, True, emails[-1]["id"], "LOW"))

for test_id, purpose, sender, subject in (
    ("IV-05", "Routine transactions matching baseline", "transactions@service.invalid", "Transaction notice"),
    ("IV-06", "Ordinary promotional delivery matching baseline", "offers@service.invalid", "Weekly catalogue"),
    ("IV-07", "Repeated user-initiated OTP delivery matching baseline", "codes@service.invalid", "Requested sign-in code"),
    ("IV-08", "Routine service notifications matching baseline", "status@service.invalid", "Service status"),
):
    emails = [_email(i, sender, seconds=20 * i, subject=subject,
                     body=f"Distinct routine generated notice {i}.") for i in range(12)]
    baseline = _profiles(
        inbox={"1m": 3, "5m": 12, "10m": 12, "30m": 12, "60m": 12},
        senders={sender: {"1m": 3, "5m": 12, "10m": 12, "30m": 12, "60m": 12}},
    )
    CASES.append((test_id, purpose, emails, baseline, True, emails[-1]["id"], "LOW"))

emails = [_email(i, f"unrelated{i}@many.invalid", seconds=60 * i) for i in range(8)]
CASES.append(("IV-09", "Moderate inbox arrival activity with sparse history", emails, None, False, emails[-1]["id"], "MEDIUM"))

emails = []
for i in range(20):
    sender = "concentrated@service.invalid" if i >= 10 else f"other{i}@service.invalid"
    body = "Repeated generated service notice." if i >= 10 else f"Distinct generated message {i}."
    emails.append(_email(i, sender, seconds=12 * i, body=body))
CASES.append(("IV-10", "Two moderate scopes plus repetition must remain Medium, not High", emails, None, False, emails[-1]["id"], "MEDIUM"))

emails = [_email(i, "boundary@service.invalid", seconds=150 * i) for i in range(5)]
CASES.append(("IV-11", "Inclusive 10-minute boundary reaches sender Medium floor of five", emails, None, False, emails[-1]["id"], "MEDIUM"))

emails = [_email(i, "outside@service.invalid", seconds=150 * i - (1 if i < 4 else 0)) for i in range(5)]
# Four earlier records are one second beyond the inclusive 10-minute window.
CASES.append(("IV-12", "Records just outside 10-minute boundary do not meet sender floor", emails, None, False, emails[-1]["id"], "LOW"))

emails = [_email(1, "single@service.invalid", seconds=0, security="Phishing")]
CASES.append(("IV-13", "Single phishing-labelled email is not a flooding burst", emails, None, False, emails[0]["id"], "LOW"))


def evaluate_case(case):
    test_id, description, emails, profiles, complete, target_id, expected = case
    results = analyze_email_flooding(emails, baseline_profiles=profiles, history_complete=complete)
    target = next(row for row in results if row["id"] == target_id)
    return {
        "test_id": test_id, "description": description, "expected": expected,
        "actual": target["risk_level"], "score": target["score"],
        "reasons": target["reasons"], "window_counts": target["window_counts"],
        "similarity_count": target["meaningful_similarity_count_10m"],
        "baseline_confidence": target["baseline_confidence"],
        "score_breakdown": target["score_breakdown"],
        "passed": target["risk_level"] == expected,
    }


def report_rows():
    return [evaluate_case(case) for case in CASES]
