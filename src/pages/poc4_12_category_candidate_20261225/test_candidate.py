from __future__ import annotations

import unittest
from unittest.mock import patch

import numpy as np
from scipy.sparse import csr_matrix

from src.pages.poc4_12_category_candidate_20261225 import candidate_impl as candidate
from src.pages.poc4_12_category_candidate_20261225 import integration_adapter
from src.pages.poc4_categorization import POC4_CANONICAL_CATEGORIES


APPROVED = set(POC4_CANONICAL_CATEGORIES) | {
    "Account and Service Notifications",
    "Orders and Delivery",
}


class TwelveCategoryPolicyTests(unittest.TestCase):
    def test_output_taxonomy_is_exactly_twelve_categories(self):
        self.assertEqual(len(candidate.POC4_HYBRID_CATEGORIES), 12)
        self.assertEqual(set(candidate.POC4_HYBRID_CATEGORIES), APPROVED)

    def _excluded_only_rules(self, category: str):
        return {
            "categories": {category: ["independent contextual purpose evidence"]},
            "triggered_rules": ["RULE_OUT_OF_TAXONOMY_PURPOSE"],
        }

    def _assert_excluded_only_is_unassigned(self, category: str):
        with patch.object(candidate, "extract_contextual_rules", return_value=self._excluded_only_rules(category)), \
             patch.object(candidate, "load_model_c_artifact") as load_artifact:
            result = candidate.classify_model_c_hybrid("A purpose notice", "Contextual body")
        load_artifact.assert_not_called()
        self.assertEqual(result["categories"], [])
        self.assertEqual(result["status"], "unassigned")
        self.assertFalse(result["ml_fallback_used"])
        self.assertEqual(
            result["ml_fallback_skipped_reason"],
            "only_out_of_taxonomy_purpose_evidence",
        )
        self.assertEqual(
            result["unassigned_reason"],
            "no_approved_category_independently_supported",
        )

    def test_feedback_only_purpose_is_unassigned_without_model_fallback(self):
        self._assert_excluded_only_is_unassigned("Feedback and Surveys")

    def test_education_only_purpose_is_unassigned_without_model_fallback(self):
        self._assert_excluded_only_is_unassigned("Education and Admissions")

    def test_independent_newsletter_category_is_retained_with_feedback_evidence(self):
        rules = {
            "categories": {
                "Feedback and Surveys": ["explicit feedback purpose"],
                "Newsletter": ["substantive editorial digest"],
            },
            "triggered_rules": ["RULE_FEEDBACK", "RULE_EDITORIAL_DIGEST"],
        }
        with patch.object(candidate, "extract_contextual_rules", return_value=rules), \
             patch.object(candidate, "load_model_c_artifact") as load_artifact:
            result = candidate.classify_model_c_hybrid("Weekly digest", "Editorial content")
        load_artifact.assert_not_called()
        self.assertEqual(result["categories"], ["Newsletter"])
        self.assertNotIn("Feedback and Surveys", result["categories"])

    def test_independent_financial_category_is_retained_with_education_evidence(self):
        rules = {
            "categories": {
                "Education and Admissions": ["admissions context"],
                "Finance and Bills": ["completed payment event"],
            },
            "triggered_rules": ["RULE_EDUCATION", "RULE_FINANCIAL_EVENT"],
        }
        with patch.object(candidate, "extract_contextual_rules", return_value=rules), \
             patch.object(candidate, "load_model_c_artifact") as load_artifact:
            result = candidate.classify_model_c_hybrid("Payment receipt", "Payment completed")
        load_artifact.assert_not_called()
        self.assertEqual(result["categories"], ["Finance and Bills"])
        self.assertNotIn("Education and Admissions", result["categories"])

    def test_independent_event_category_is_retained_with_education_evidence(self):
        rules = {
            "categories": {
                "Education and Admissions": ["course context"],
                "Events and Invitations": ["scheduled attendance event"],
            },
            "triggered_rules": ["RULE_EDUCATION", "RULE_ORGANIZED_EVENT"],
        }
        with patch.object(candidate, "extract_contextual_rules", return_value=rules), \
             patch.object(candidate, "load_model_c_artifact") as load_artifact:
            result = candidate.classify_model_c_hybrid("Live workshop invitation", "Attend on a scheduled date")
        load_artifact.assert_not_called()
        self.assertEqual(result["categories"], ["Events and Invitations"])

    def test_model_fallback_remains_available_without_excluded_purpose(self):
        class Vectorizer:
            def transform(self, _values):
                return csr_matrix([[1.0]])

        class Model:
            def decision_function(self, _features):
                return np.asarray([0.5] + [-1.0] * (len(POC4_CANONICAL_CATEGORIES) - 1))

        artifact = {
            "word_vectorizer": Vectorizer(),
            "char_vectorizer": Vectorizer(),
            "model": Model(),
            "categories": list(POC4_CANONICAL_CATEGORIES),
            "thresholds": np.asarray([0.0] * len(POC4_CANONICAL_CATEGORIES)),
        }
        with patch.object(candidate, "extract_contextual_rules", return_value={"categories": {}, "triggered_rules": []}):
            result = candidate.classify_model_c_hybrid("General message", "Ordinary text", artifact=artifact)
        self.assertEqual(result["categories"], ["Business"])
        self.assertEqual(result["classification_source"], "ML_FALLBACK")
        self.assertTrue(result["ml_fallback_used"])

    def test_academic_admission_does_not_become_job_application(self):
        result = candidate.classify_model_c_hybrid(
            "Admission registration complete",
            "Your college admission registration is complete. Review your application status in the student portal.",
            artifact={
                "word_vectorizer": type("V", (), {"transform": lambda self, values: csr_matrix([[1.0]])})(),
                "char_vectorizer": type("V", (), {"transform": lambda self, values: csr_matrix([[1.0]])})(),
                "model": type("M", (), {"decision_function": lambda self, features: np.asarray([-1.0] * len(POC4_CANONICAL_CATEGORIES))})(),
                "categories": list(POC4_CANONICAL_CATEGORIES),
                "thresholds": np.asarray([0.0] * len(POC4_CANONICAL_CATEGORIES)),
            },
        )
        self.assertNotIn("Job Application", result["categories"])
        self.assertNotIn("Education and Admissions", result["categories"])

    def test_account_service_category_is_preserved(self):
        result = candidate.classify_model_c_hybrid(
            "Sign-in code delivered",
            "A one-time sign-in code was delivered and expires shortly.",
        )
        self.assertIn("Account and Service Notifications", result["categories"])
        self.assertTrue(set(result["categories"]).issubset(APPROVED))

    def test_order_delivery_category_is_preserved(self):
        result = candidate.classify_model_c_hybrid(
            "Order shipment update",
            "Your order is packed and has been dispatched. Tracking reference: ZX48291.",
        )
        self.assertIn("Orders and Delivery", result["categories"])
        self.assertTrue(set(result["categories"]).issubset(APPROVED))

    def test_completed_payment_remains_finance_and_bills(self):
        result = candidate.classify_model_c_hybrid(
            "Payment successful",
            "Your payment of 24.00 credits was received successfully. This is a receipt.",
        )
        self.assertIn("Finance and Bills", result["categories"])
        self.assertTrue(set(result["categories"]).issubset(APPROVED))

    def test_promotion_category_is_preserved(self):
        result = candidate.classify_model_c_hybrid(
            "Limited-time book offer",
            "Browse the book collection and save 20 percent this week.",
        )
        self.assertIn("Promotions", result["categories"])
        self.assertTrue(set(result["categories"]).issubset(APPROVED))

    def test_scheduled_education_event_keeps_only_approved_event_label(self):
        result = candidate.classify_model_c_hybrid(
            "Join our live AI workshop",
            "Join the instructor-led workshop on June 12 at 2 PM. Register to attend the live session and learn with the speakers.",
        )
        self.assertIn("Events and Invitations", result["categories"])
        self.assertNotIn("Education and Admissions", result["categories"])
        self.assertTrue(set(result["categories"]).issubset(APPROVED))

    def test_adapter_preserves_unassigned_as_status_and_json_null_primary(self):
        with patch.object(
            integration_adapter.candidate_impl,
            "classify_model_c_hybrid",
            return_value={"categories": [], "status": "unassigned", "rules_triggered": []},
        ):
            result = integration_adapter.categorize_email("Subject", "Body")
        self.assertIsNone(result["primary_category"])
        self.assertEqual(result["secondary_categories"], [])
        self.assertEqual(result["all_categories"], [])
        self.assertEqual(result["status"], "unassigned")

    def test_adapter_filters_any_unapproved_output_category(self):
        with patch.object(
            integration_adapter.candidate_impl,
            "classify_model_c_hybrid",
            return_value={
                "categories": ["Newsletter", "Education and Admissions"],
                "category_sources": {"Newsletter": "RULE", "Education and Admissions": "RULE"},
                "category_reasons": {},
            },
        ):
            result = integration_adapter.categorize_email("Subject", "Body")
        self.assertEqual(result["all_categories"], ["Newsletter"])
        self.assertEqual(result["primary_category"], "Newsletter")
        self.assertEqual(result["status"], "categorized")


if __name__ == "__main__":
    unittest.main(verbosity=2)
