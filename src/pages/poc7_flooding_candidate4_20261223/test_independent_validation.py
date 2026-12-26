"""Independent synthetic Candidate 4 checks, separate from the fixed 20 cases."""

import unittest

from candidate_impl import analyze_email_flooding
from independent_validation import _email, report_rows


class IndependentFloodingChecks(unittest.TestCase):
    def test_predeclared_independent_scenarios(self):
        for row in report_rows():
            with self.subTest(test_id=row["test_id"]):
                self.assertEqual(row["actual"], row["expected"], row["reasons"])

    def test_severe_longer_duration_burst_without_similarity(self):
        emails = [_email(i, f"sender{i % 100}@unrelated.invalid", seconds=9 * i)
                  for i in range(200)]
        result = analyze_email_flooding(emails)
        target = next(row for row in result if row["id"] == emails[-1]["id"])
        self.assertEqual(target["risk_level"], "HIGH")
        self.assertEqual(target["window_counts"]["inbox"]["30m"], 200)
        self.assertEqual(target["meaningful_similarity_count_10m"], 1)
        self.assertTrue(any("inbox extreme absolute volume" in reason for reason in target["reasons"]))

    def test_spam_and_phishing_labels_do_not_change_score(self):
        base = _email(900, "single@service.invalid", seconds=0)
        results = []
        for label in (None, "Spam", "Phishing", "Safe"):
            row = dict(base)
            if label:
                row["security_classification"] = label
            results.append(analyze_email_flooding([row])[0])
        self.assertEqual({row["score"] for row in results}, {0})
        self.assertEqual({row["risk_level"] for row in results}, {"LOW"})

    def test_missing_domain_metadata_is_not_zero_domain_activity_evidence(self):
        row = _email(901, "unknown@service.invalid", seconds=0)
        result = analyze_email_flooding([row])[0]
        self.assertFalse(result["domain_scope_available"])
        self.assertEqual(result["window_counts"]["domain"], {"1m": 0, "5m": 0, "10m": 0, "30m": 0, "60m": 0})
        self.assertEqual(result["baseline_evidence"]["domain"]["level"], "LOW")

    def test_duplicate_ids_are_rejected(self):
        row = _email(902, "same@service.invalid", seconds=0)
        with self.assertRaisesRegex(ValueError, "Duplicate email ID"):
            analyze_email_flooding([row, dict(row)])

    def test_unsorted_input_is_chronologically_consistent(self):
        early = _email(903, "order@service.invalid", seconds=0)
        late = _email(904, "order@service.invalid", seconds=240)
        forward = {row["id"]: row for row in analyze_email_flooding([early, late])}
        reverse = {row["id"]: row for row in analyze_email_flooding([late, early])}
        self.assertEqual(forward[late["id"]]["window_counts"], reverse[late["id"]]["window_counts"])
        self.assertEqual(forward[late["id"]]["window_counts"]["sender"]["5m"], 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
