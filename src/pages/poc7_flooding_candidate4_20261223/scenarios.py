"""Twenty fixed offline scenarios for isolated POC7 Candidate 4.

Expected outcomes are preserved from the approved conceptual scenario table.
Synthetic-only; labels describe flooding severity, not security classification.
"""

from datetime import datetime, timedelta, timezone

WINDOWS = ("1m", "5m", "10m", "30m", "60m")


def _profile(inbox=None, senders=None, domains=None):
    def expand(values):
        values = values or {}
        values = dict(values)
        # Fill omitted windows with a coherent proportional history profile;
        # avoid accidentally declaring zero historical activity at a shorter
        # window when a normal 10-minute baseline was explicitly supplied.
        if "10m" in values:
            values.setdefault("1m", round(values["10m"] / 10))
            values.setdefault("5m", round(values["10m"] / 2))
            values.setdefault("30m", values["10m"] * 3)
            values.setdefault("60m", values["10m"] * 6)
        elif "5m" in values:
            values.setdefault("1m", round(values["5m"] / 5))
            values.setdefault("10m", values["5m"] * 2)
            values.setdefault("30m", values["5m"] * 6)
            values.setdefault("60m", values["5m"] * 12)
        return {window: {"samples": [int(values.get(window, 0))] * 4} for window in WINDOWS}
    sender_profiles = {key: expand(value) for key, value in (senders or {}).items()}
    domain_profiles = {key: expand(value) for key, value in (domains or {}).items()}
    return {"inbox": expand(inbox), "senders": sender_profiles, "domains": domain_profiles}


def _emails(key, count, *, sender_fn=None, body_fn=None, subject="Routine update",
            step_seconds=30, org_domain_fn=None):
    start = datetime(2026, 12, 23, 15, 0, tzinfo=timezone.utc)
    rows = []
    for index in range(count):
        sender = sender_fn(index) if sender_fn else "notice@sender.invalid"
        row = {
            "id": f"c4-{key}-{index:03d}", "sender": sender,
            "subject": subject,
            "body": body_fn(index) if body_fn else "A routine status message is available for review.",
            "timestamp": (start + timedelta(seconds=index * step_seconds)).isoformat(),
        }
        if org_domain_fn:
            row["organization_domain"] = org_domain_fn(index)
        rows.append(row)
    return rows


def _scenario(key, purpose, expected, emails, profiles=None, history_complete=True):
    return {"id": f"C4-{key}", "purpose": purpose, "expected": expected,
            "emails": emails, "baseline_profiles": profiles or _profile(),
            "history_complete": history_complete, "target_id": emails[-1]["id"]}


CASES = [
    _scenario("ORDINARY-SERVICE", "three routine service notices in normal activity", "LOW",
              _emails("ordinary", 3)),
    _scenario("EXPECTED-TRANSACTIONS", "twelve distinct transactions matching baseline 15 per ten minutes", "LOW",
              _emails("tx-normal", 12, body_fn=lambda i: f"Purchase {i} settled; receipt reference R{i:04d}."),
              _profile(inbox={"5m": 7, "10m": 15}, senders={"notice@sender.invalid": {"5m": 7, "10m": 15}})),
    _scenario("TRANSACTION-DEVIATION", "twelve distinct transactions versus sender baseline 2 per ten minutes", "MEDIUM",
              _emails("tx-medium", 12, body_fn=lambda i: f"Purchase {i} settled; receipt reference R{i:04d}."),
              _profile(inbox={"10m": 2}, senders={"notice@sender.invalid": {"10m": 2}})),
    _scenario("SEVERE-TRANSACTION-BURST", "thirty distinct transactions versus sender baseline 1 per ten minutes", "HIGH",
              _emails("tx-high", 30, body_fn=lambda i: f"Purchase {i} settled; receipt reference R{i:04d}."),
              _profile(inbox={"10m": 1}, senders={"notice@sender.invalid": {"10m": 1}})),
    _scenario("REPEATED-SERVICE-MEDIUM", "five repeated service notices versus baseline 1 per ten minutes", "MEDIUM",
              _emails("repeat-med", 5, body_fn=lambda i: "A routine service status is ready for your review."),
              _profile(inbox={"10m": 1}, senders={"notice@sender.invalid": {"10m": 1}})),
    _scenario("REPEATED-SERVICE-HIGH", "twenty repeated service notices versus baseline 1 per ten minutes", "HIGH",
              _emails("repeat-high", 20, step_seconds=25, body_fn=lambda i: "A routine service status is ready for your review."),
              _profile(inbox={"10m": 1}, senders={"notice@sender.invalid": {"10m": 1}})),
    _scenario("EXPECTED-PROMOTION", "scheduled promotional delivery matching baseline 10 per ten minutes", "LOW",
              _emails("promo-normal", 12, body_fn=lambda i: f"Your weekly catalogue item {i} is available."),
              _profile(inbox={"10m": 10}, senders={"notice@sender.invalid": {"10m": 10}})),
    _scenario("PROMOTION-EXTREME", "forty campaign messages in five minutes versus baseline 1", "HIGH",
              _emails("promo-high", 40, step_seconds=5, body_fn=lambda i: f"Campaign item {i} is available."),
              _profile(inbox={"5m": 1, "10m": 1}, senders={"notice@sender.invalid": {"5m": 1, "10m": 1}})),
    _scenario("PROMOTION-MEDIUM", "eighteen campaign messages in ten minutes versus baseline 3", "MEDIUM",
              _emails("promo-med", 18, body_fn=lambda i: f"Campaign item {i} is available."),
              _profile(inbox={"10m": 3}, senders={"notice@sender.invalid": {"10m": 3}})),
    _scenario("SENDER-NORMAL-BASELINE", "twelve messages from one sender matching its normal baseline", "LOW",
              _emails("sender-normal", 12, body_fn=lambda i: f"Routine update {i}."),
              _profile(inbox={"10m": 12}, senders={"notice@sender.invalid": {"10m": 12}})),
    _scenario("MULTISENDER-MODERATE", "twenty arrivals in five minutes from ten senders versus inbox baseline 4", "MEDIUM",
              _emails("multi-med", 20, sender_fn=lambda i: f"sender{i % 10}@team.invalid",
                      body_fn=lambda i: f"Different work update {i}.", step_seconds=12),
              _profile(inbox={"5m": 4})),
    _scenario("MULTISENDER-SEVERE", "fifty arrivals in five minutes from 25 senders versus baseline 5", "HIGH",
              _emails("multi-high", 50, sender_fn=lambda i: f"sender{i % 25}@team.invalid",
                      body_fn=lambda i: f"Different update {i}.", step_seconds=5),
              _profile(inbox={"5m": 5})),
    _scenario("BUSY-HOUR-NORMAL", "thirty senders arrive during a historically busy period", "LOW",
              _emails("busy-normal", 30, sender_fn=lambda i: f"sender{i}@team.invalid",
                      body_fn=lambda i: f"Distinct normal work item {i}.", step_seconds=15),
              _profile(inbox={"10m": 30})),
    _scenario("DOMAIN-MODERATE", "24 notices across one organizational domain versus baseline 2", "MEDIUM",
              _emails("domain-med", 24, sender_fn=lambda i: f"user{i % 6}@org.invalid",
                      body_fn=lambda i: f"Distinct account service event {i}.",
                      org_domain_fn=lambda i: "org.invalid"),
              _profile(inbox={"10m": 24}, domains={"org.invalid": {"10m": 2}})),
    _scenario("DOMAIN-SEVERE", "45 notices across one organizational domain versus baseline 3", "HIGH",
              _emails("domain-high", 45, sender_fn=lambda i: f"user{i % 12}@org.invalid",
                      body_fn=lambda i: f"Different service event {i}.", step_seconds=10,
                      org_domain_fn=lambda i: "org.invalid"),
              _profile(inbox={"10m": 45}, domains={"org.invalid": {"10m": 3}})),
    _scenario("NEWSLETTER-EXPECTED", "large weekly newsletter wave matching established inbox baseline", "LOW",
              _emails("newsletter", 60, sender_fn=lambda i: f"reader{i % 30}@example.invalid",
                      body_fn=lambda i: f"Weekly issue {i} is ready.", step_seconds=5),
              _profile(inbox={"5m": 60, "10m": 60})),
    _scenario("AUTO-LOOP-SPARSE", "ten automated messages in one minute with no history", "HIGH",
              _emails("loop", 10, step_seconds=5, body_fn=lambda i: f"Automated event {i} recorded."),
              _profile(), history_complete=False),
    _scenario("SPARSE-HISTORY-MODERATE", "eight mixed-sender arrivals in ten minutes with short history", "MEDIUM",
              _emails("sparse", 8, sender_fn=lambda i: f"sender{i}@mixed.invalid",
                      body_fn=lambda i: f"Independent message {i}.", step_seconds=60),
              _profile(), history_complete=False),
    _scenario("BUSY-MAILBOX-NORMAL", "60 inbox arrivals in ten minutes against historical P95 55", "LOW",
              _emails("busy-mailbox", 60, sender_fn=lambda i: f"sender{i}@mixed.invalid",
                      body_fn=lambda i: f"Routine work update {i}.", step_seconds=10),
              _profile(inbox={"10m": 55})),
    _scenario("CONVERSATION-SPREAD", "eight varied conversation messages spread over an hour", "LOW",
              _emails("conversation", 8, subject="Re: Project coordination",
                      body_fn=lambda i: ["Agenda draft ready.", "Can you check the schedule?",
                                         "I added the notes.", "The next call moved.",
                                         "I will review the proposal.", "Please assign the checklist.",
                                         "I sent the summary.", "Thanks for the feedback."][i],
                      step_seconds=600),
              _profile()),
]


def single_email_security_independence_case():
    return {
        "id": "C4-SINGLE-SECURITY-INDEPENDENCE",
        "purpose": "one email labelled Phishing by the security pipeline does not become a flooding event",
        "emails": [{
            "id": "c4-single-security", "sender": "security-test@fictional.invalid",
            "subject": "One simulated security notice",
            "body": "A single simulated message was received.",
            "timestamp": "2026-12-23T15:00:00Z",
            "security_classification": "Phishing",
        }],
        "expected_flooding": "LOW",
        "expected_security_passthrough": "Phishing",
    }
