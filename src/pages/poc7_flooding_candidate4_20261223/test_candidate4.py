"""Candidate 4 fixed scenario and policy tests; synthetic data only."""

import unittest
from datetime import datetime, timedelta, timezone

from candidate_impl import analyze_email_flooding
from scenarios import CASES, single_email_security_independence_case


class FixedTwentyScenarioTests(unittest.TestCase):
    def test_all_twenty_predefined_expected_outcomes(self):
        self.assertEqual(len(CASES), 20)
        for case in CASES:
            with self.subTest(case=case["id"]):
                results = analyze_email_flooding(
                    case["emails"], baseline_profiles=case["baseline_profiles"],
                    history_complete=case["history_complete"],
                )
                target = next(row for row in results if row["id"] == case["target_id"])
                self.assertEqual(target["risk_level"], case["expected"])

    def test_single_email_security_classification_does_not_change_flooding(self):
        case = single_email_security_independence_case()
        outputs = []
        for security in (None, "Phishing", "Spam", "Safe"):
            email = dict(case["emails"][0])
            if security is None:
                email.pop("security_classification", None)
            else:
                email["security_classification"] = security
            outputs.append(analyze_email_flooding([email])[0])
        self.assertEqual({row["risk_level"] for row in outputs}, {case["expected_flooding"]})
        self.assertEqual({row["score"] for row in outputs}, {0})
        self.assertEqual([row.get("security_classification") for row in outputs],
                         [None, "Phishing", "Spam", "Safe"])

    def test_future_activity_is_not_used_as_history(self):
        start = datetime.fromisoformat("2026-12-23T15:00:00+00:00")
        history = [{
            "id": f"history-{week}", "sender": "batch@fictional.invalid",
            "subject": "Routine status", "body": "A normal status notice.",
            "timestamp": (start - timedelta(days=7 * week)).isoformat(),
        } for week in (1, 2, 3)]
        burst = [{
            "id": f"target-{index:02d}", "sender": "batch@fictional.invalid",
            "subject": "Repeated update", "body": "The same routine update is available.",
            "timestamp": (start + timedelta(seconds=index * 20)).isoformat(),
        } for index in range(20)]
        future = [{
            "id": f"future-{index:02d}", "sender": "batch@fictional.invalid",
            "subject": "Later activity", "body": f"Later routine update {index}.",
            "timestamp": (start + timedelta(days=7, seconds=index * 5)).isoformat(),
        } for index in range(80)]
        without_future = analyze_email_flooding(history + burst, history_complete=True)
        with_future = analyze_email_flooding(history + burst + future, history_complete=True)
        target_a = next(row for row in without_future if row["id"] == "target-19")
        target_b = next(row for row in with_future if row["id"] == "target-19")
        self.assertEqual(target_a["baseline_evidence"]["sender"]["baseline"]["p95"],
                         target_b["baseline_evidence"]["sender"]["baseline"]["p95"])
        self.assertEqual(target_a["risk_level"], target_b["risk_level"])
        self.assertEqual(target_b["baseline_confidence"]["sender"]["10m"], "HIGH")

    def test_sparse_history_uses_absolute_medium_fallback(self):
        case = next(item for item in CASES if item["id"] == "C4-SPARSE-HISTORY-MODERATE")
        target = next(row for row in analyze_email_flooding(case["emails"], history_complete=False)
                      if row["id"] == case["target_id"])
        self.assertEqual(target["risk_level"], "MEDIUM")
        self.assertEqual(target["baseline_confidence"]["inbox"]["10m"], "LOW")

    def test_timezone_naive_timestamp_is_rejected(self):
        email = {
            "id": "c4-naive", "sender": "sender@fictional.invalid",
            "subject": "Routine update", "body": "A routine update.",
            "timestamp": "2026-12-23T15:00:00",
        }
        with self.assertRaisesRegex(ValueError, "timezone offset"):
            analyze_email_flooding([email])

    def test_duplicate_identity_is_rejected(self):
        email = {
            "id": "c4-duplicate", "sender": "sender@fictional.invalid",
            "subject": "Routine update", "body": "A routine update.",
            "timestamp": "2026-12-23T15:00:00Z",
        }
        with self.assertRaisesRegex(ValueError, "Duplicate email ID"):
            analyze_email_flooding([email, dict(email)])

    def test_input_order_does_not_change_rolling_count(self):
        later = {
            "id": "c4-order-b", "sender": "sender@fictional.invalid",
            "subject": "A later update", "body": "Later update.",
            "timestamp": "2026-12-23T15:04:00Z",
        }
        earlier = {
            "id": "c4-order-a", "sender": "sender@fictional.invalid",
            "subject": "An earlier update", "body": "Earlier update.",
            "timestamp": "2026-12-23T15:00:00Z",
        }
        first = analyze_email_flooding([earlier, later])
        reversed_input = analyze_email_flooding([later, earlier])
        by_id_a = {row["id"]: row for row in first}
        by_id_b = {row["id"]: row for row in reversed_input}
        self.assertEqual(by_id_a["c4-order-b"]["window_counts"],
                         by_id_b["c4-order-b"]["window_counts"])
        self.assertEqual(by_id_a["c4-order-b"]["window_counts"]["sender"]["5m"], 2)

    def test_identical_arrival_sets_are_scored_once(self):
        phrases = [
            "Amber orchard and paper lanterns were listed for review.",
            "Quartz bicycle wheels crossed a quiet mountain path.",
            "Cedar notebooks and violet markers arrived before noon.",
            "Copper teacups rested beside a folded linen map.",
            "Silver clouds moved above the northern meadow.",
            "Wooden music stands were stored near the west wall.",
            "Green ceramic tiles covered the small garden path.",
            "Woven baskets held apples beside the kitchen window.",
        ]
        start = datetime(2026, 12, 23, 15, 0, tzinfo=timezone.utc)
        emails = [{
            "id": f"c4-overlap-{i}", "sender": "one@fictional.invalid",
            "subject": f"Distinct generated subject {i}", "body": phrases[i],
            "timestamp": (start + timedelta(seconds=i * 5)).isoformat(),
        } for i in range(len(phrases))]
        target = next(row for row in analyze_email_flooding(emails)
                      if row["id"] == emails[-1]["id"])
        self.assertEqual(target["risk_level"], "MEDIUM")
        self.assertEqual(target["overlap_evidence"]["raw_scope_points"], 70)
        self.assertEqual(target["overlap_evidence"]["adjusted_scope_points"], 35)
        self.assertEqual(target["overlap_evidence"]["overlap_deduction"], 35)
        self.assertEqual(target["score"], 35)
        self.assertEqual(len(target["overlap_evidence"]["identical_arrival_groups"]), 1)

    def test_equal_counts_from_different_windows_are_not_deduplicated(self):
        start = datetime(2026, 12, 23, 15, 0, tzinfo=timezone.utc)
        emails = []
        # Twenty messages from one sender span ten minutes, but only ten
        # fall in the final five-minute inbox window.
        for i in range(20):
            emails.append({
                "id": f"c4-distinct-sender-{i}", "sender": "one@service.invalid",
                "subject": f"Sender item {i}", "body": f"Distinct sender event wording item {i}.",
                "timestamp": (start + timedelta(seconds=i * 30)).isoformat(),
            })
        # Ten other senders arrive during that same five-minute inbox window.
        for i in range(9):
            emails.append({
                "id": f"c4-distinct-inbox-{i}", "sender": f"sender{i}@team.invalid",
                "subject": f"Inbox item {i}", "body": f"Unique message text for inbox item {i}.",
                "timestamp": (start + timedelta(seconds=300 + i * 20)).isoformat(),
            })
        target_id = "c4-distinct-sender-19"
        target = next(row for row in analyze_email_flooding(emails)
                      if row["id"] == target_id)
        self.assertEqual(target["window_counts"]["inbox"]["5m"], 20)
        self.assertEqual(target["window_counts"]["sender"]["10m"], 20)
        self.assertEqual(target["overlap_evidence"]["overlap_deduction"], 0)
        self.assertEqual(target["overlap_evidence"]["raw_scope_points"], 110)
        self.assertEqual(target["score"], 100)
        self.assertEqual(target["risk_level"], "HIGH")

    def test_baseline_reporting_separates_samples_completeness_and_fallback(self):
        email = {
            "id": "c4-baseline-report", "sender": "sender@fictional.invalid",
            "subject": "Routine note", "body": "Generated routine note.",
            "timestamp": "2026-12-23T15:00:00Z",
        }
        profiles = {"inbox": {"10m": {"samples": [0, 1, 0, 1]}}}
        row = analyze_email_flooding([email], baseline_profiles=profiles,
                                     history_complete=False)[0]
        self.assertEqual(row["baseline_confidence"]["inbox"]["10m"], "MEDIUM")
        report = row["baseline_reporting"]
        self.assertEqual(report["historical_sample_availability"]["inbox"]["10m"]["sample_count"], 4)
        self.assertEqual(report["history_completeness"], "UNVERIFIED")
        self.assertFalse(report["baseline_eligibility"]["inbox"]["10m"])
        self.assertTrue(report["absolute_volume_fallback_used"]["inbox"]["10m"])
        self.assertEqual(report["status_message"],
                         "Historical baseline unverified; absolute-volume fallback used.")
        self.assertEqual(report["organization_domain_availability"], "UNAVAILABLE")

    def test_verified_sender_high_uses_70_while_absolute_high_uses_75(self):
        start = datetime(2026, 12, 23, 15, 0, tzinfo=timezone.utc)
        emails = [{
            "id": f"c4-high-{i}", "sender": "burst@service.invalid",
            "subject": f"Generated item {i}", "body": f"Different synthetic detail {i}.",
            "timestamp": (start + timedelta(seconds=i * 20)).isoformat(),
        } for i in range(20)]
        row_absolute = next(item for item in analyze_email_flooding(emails)
                            if item["id"] == emails[-1]["id"])
        self.assertEqual(row_absolute["score_breakdown"]["sender"], 75)
        self.assertEqual(row_absolute["risk_level"], "HIGH")

        profiles = {
            "inbox": {"1m": {"samples": [3] * 4}, "5m": {"samples": [10] * 4},
                      "10m": {"samples": [20] * 4}, "30m": {"samples": [20] * 4},
                      "60m": {"samples": [20] * 4}},
            "senders": {"burst@service.invalid": {
                "1m": {"samples": [3] * 4}, "5m": {"samples": [10] * 4},
                "10m": {"samples": [3] * 4}, "30m": {"samples": [20] * 4},
                "60m": {"samples": [20] * 4}}},
        }
        row_verified = next(item for item in analyze_email_flooding(
            emails, baseline_profiles=profiles, history_complete=True)
            if item["id"] == emails[-1]["id"])
        self.assertEqual(row_verified["score_breakdown"]["sender"], 70)
        self.assertEqual(row_verified["risk_level"], "HIGH")


if __name__ == "__main__":
    unittest.main()
