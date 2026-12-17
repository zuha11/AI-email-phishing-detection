"""Regression checks for the Python email analysis API contract."""
import unittest
from pathlib import Path
import os
import json
from copy import deepcopy
from unittest.mock import patch

import pandas as pd

with patch.dict(os.environ, {
    "PHISHSENSE_ENV": "development",
    "AUTH_RATE_LIMIT_STORAGE_URI": "memory://",
    "AUTH_ALLOWED_ORIGINS": "http://localhost:5173",
    "AUTH_COOKIE_SECURE": "false",
}):
    from backend.app import app

from backend import security_analysis
from backend.feedback_repository import VerifiedRecipientFeedback, message_fingerprint
from src.pages.poc2_selected_model import _PROMO_CTA_RE, _evidence_rule, predict_poc2_email
from src.pages.poc4_categorization import (
    build_poc4_feature_text,
    choose_poc4_body,
    normalize_poc4_categories,
    threshold_poc4_categories,
)


class SecurityAnalysisApiTests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def _post_analyze_with_stubbed_models(
        self, payload, *, p2_prediction="non-spam", p3_prediction="legitimate",
        categories=None, spam_evidence=None, category_calls=None, call_order=None,
        category_status="synthetic",
    ):
        p2_result = {
            "prediction": p2_prediction, "final_prediction": p2_prediction,
            "raw_prediction": p2_prediction, "original_ml_prediction": p2_prediction,
            "decision_score": -0.8, "rule_applied": False, "rule_code": None,
            "spam_evidence": spam_evidence or {
                "unsolicited_intent": False, "promotional_offer": False,
                "call_to_action": False, "bulk_distribution": False,
            },
        }
        p3_result = {
            "prediction": p3_prediction,
            "decision_score": -0.2 if p3_prediction == "legitimate" else 0.5,
            "model_score_strength": "moderate",
            "score_distance_from_threshold": 0.3,
        }
        def fake_poc2(**_kwargs):
            if call_order is not None:
                call_order.append("POC2")
            return p2_result

        def fake_poc3(*_args, **_kwargs):
            if call_order is not None:
                call_order.append("POC3")
            return p3_result

        def fake_category(subject, body):
            if category_calls is not None:
                category_calls.append((subject, body))
            if call_order is not None:
                call_order.append("POC4")
            return {"categories": categories or [], "status": category_status, "error": None}

        original_classifier = security_analysis.classify_email

        def fake_classifier(evidence):
            if call_order is not None:
                call_order.append("Review routing")
            return original_classifier(evidence)

        with patch.object(security_analysis, "_load_model", return_value=(
            {"decision_threshold": -0.07049747833462386}, None,
        )):
            with patch.object(security_analysis, "_model_result", side_effect=fake_poc3):
                with patch.object(security_analysis, "predict_poc2_email", side_effect=fake_poc2):
                    with patch.object(security_analysis, "_category_result", side_effect=fake_category):
                        with patch.object(security_analysis, "classify_email", side_effect=fake_classifier):
                            with patch.object(security_analysis, "assess_transaction_review", return_value={
                                "review": False, "reason": "", "authentication": "aligned_pass",
                            }):
                                return self.client.post("/api/analyze", json=payload)

    def test_health_and_analysis_response_contract(self):
        self.assertEqual(self.client.get("/api/health").status_code, 200)
        response = self.client.post("/api/analyze", json={
            "sender": "Notice <notice@example.test>",
            "subject": "A routine service notice",
            "body": "This is a local API compatibility check.",
        })
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertIn(payload["classification"], {"Safe", "Spam", "Phishing", "Review"})
        self.assertIn("risk_score", payload)
        self.assertIn("risk_level", payload)
        self.assertIn("phishing", payload["ml"])
        self.assertIn("spam", payload["ml"])

        phishing = payload["ml"]["phishing"]
        self.assertIn(phishing["prediction"], {"phishing", "legitimate", "unavailable"})
        self.assertIn("decision_score", phishing)
        self.assertIsNone(phishing["confidence"])
        self.assertIn(phishing["model_score_strength"], {
            "low", "moderate", "high", "unavailable"
        })
        self.assertIn("score_distance_from_threshold", phishing)
        self.assertIn("not a probability", phishing["confidence_note"])
        self.assertIn("poc3_security", payload)
        self.assertEqual(payload["poc3_security"]["model_prediction"], phishing["prediction"])
        self.assertIn("sender_role_evidence", payload)
        self.assertIn(payload["sender_role_evidence"]["role"], {
            "unknown", "operational_transactional", "broadcast_promotional",
        })
        self.assertIn(payload["sender_role_evidence"]["authentication_status"], {
            "verified_aligned", "unknown_or_unverified",
        })

        # POC2 remains on its adapter contract and is returned separately.
        self.assertIn("prediction", payload["ml"]["spam"])
        self.assertIn("model_path", payload["ml"]["spam"])

    def test_api_full_path_routes_cross_field_support_purpose_and_preserves_poc4_evidence(self):
        response = self._post_analyze_with_stubbed_models({
            "sender": "Support Desk <support@service.example.test>",
            "subject": "Support ticket update",
            "body": "Your case was resolved. Ticket reference SUP-48291.",
            "headers": {"Authentication-Results": (
                "mx; spf=pass smtp.mailfrom=service.example.test; "
                "dkim=pass header.d=service.example.test; "
                "dmarc=pass header.from=service.example.test"
            )},
        }, categories=["Customer Support"])
        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual(result["classification"], "Safe")
        self.assertEqual(result["inbox_tab"], "Primary")
        self.assertEqual(result["routing_reason_code"], 'CLASSIFY_PRIMARY_CONTEXTUAL_PURPOSE')
        self.assertEqual(result["categories"], ["Customer Support"])

    def test_new_central_policy_api_routes_verified_purpose_and_ordinary_otp(self):
        cases = (
            ({
                "sender": "Service <service@example.test>",
                "subject": "Order confirmation",
                "body": "Your order was confirmed. Order number ORD-4831.",
                "headers": {"Authentication-Results": (
                    "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
                    "dmarc=pass header.from=example.test"
                )},
            }, "Safe", "Primary"),
            ({
                "sender": "Login <login@example.test>",
                "subject": "Your sign-in code",
                "body": "Your one-time verification code is 483921. It expires in five minutes.",
                "headers": {"Authentication-Results": (
                    "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
                    "dmarc=pass header.from=example.test"
                )},
            }, "Safe", "Primary"),
        )
        for payload, expected_classification, expected_tab in cases:
            with self.subTest(category=expected_classification, purpose=payload["subject"]):
                response = self._post_analyze_with_stubbed_models(payload)
                self.assertEqual(response.status_code, 200)
                result = response.get_json()
                self.assertEqual(result["classification"], expected_classification)
                self.assertEqual(result["inbox_tab"], expected_tab)
                self.assertTrue(result["routing_reason_code"].startswith("CLASSIFY_PRIMARY_"))

    def test_poc4_category_alone_does_not_make_ambiguous_email_safe(self):
        response = self._post_analyze_with_stubbed_models({
            "sender": "Notice <notice@service.example.test>",
            "subject": "A brief update",
            "body": "Please review the information below.",
            "headers": {"Authentication-Results": (
                "mx; spf=pass smtp.mailfrom=service.example.test; "
                "dkim=pass header.d=service.example.test; "
                "dmarc=pass header.from=service.example.test"
            )},
        }, categories=["Finance & Bills"])
        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual(result["categories"], ["Finance and Bills"])
        self.assertEqual(result["classification"], 'Safe')
        self.assertEqual(result["inbox_tab"], "Primary")

    def test_api_full_path_support_language_does_not_clear_credential_harvesting(self):
        response = self._post_analyze_with_stubbed_models({
            "sender": "Support Desk <support@service.example.test>",
            "subject": "Support ticket update",
            "body": "Your case was updated. Ticket reference SUP-48291. "
                    "Provide your password to continue.",
            "headers": {"Authentication-Results": (
                "mx; spf=pass smtp.mailfrom=service.example.test; "
                "dkim=pass header.d=service.example.test; "
                "dmarc=pass header.from=service.example.test"
            )},
        }, p3_prediction="phishing", categories=["Customer Support"])
        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual(result["classification"], "Phishing")
        self.assertEqual(result["inbox_tab"], "Phishing")
        self.assertEqual(result["routing_reason_code"], "ROUTE_CONFIRMED_PHISHING")
        self.assertIn("POC3_R4", {rule["id"] for rule in result["poc3_rules"]})

    def test_api_review_campaign_with_independent_content_routes_safe_primary(self):
        response = self._post_analyze_with_stubbed_models({
            "sender": "Offers <offers@campaign.example.test>",
            "subject": "Weekly collection: 20% off",
            "body": (
                "This weekly newsletter presents our seasonal collection. "
                "Shop now to explore the offers. Unsubscribe or manage preferences."
            ),
            "headers": {
                "List-Unsubscribe": "<https://campaign.example.test/unsubscribe>",
                "Authentication-Results": (
                    "mx; spf=pass smtp.mailfrom=campaign.example.test; "
                    "dkim=pass header.d=campaign.example.test; "
                    "dmarc=pass header.from=campaign.example.test"
                ),
            },
        }, p2_prediction="review")
        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual(result["poc2_security"]["final_prediction"], "review")
        self.assertEqual(result["classification"], "Safe")
        self.assertEqual(result["inbox_tab"], "Primary")
        self.assertEqual(result["routing_reason_code"], 'CLASSIFY_PRIMARY_CORROBORATED_CAMPAIGN')

    def test_api_campaign_header_and_footer_alone_route_safe_when_all_gates_pass(self):
        response = self._post_analyze_with_stubbed_models({
            "sender": "Mailing List <digest@campaign.example.test>",
            "subject": "Message preferences",
            "body": "Unsubscribe or manage preferences using the options provided.",
            "headers": {
                "List-ID": "<updates.campaign.example.test>",
                "List-Unsubscribe": "<mailto:unsubscribe@campaign.example.test>",
                "Authentication-Results": (
                    "mx; spf=pass smtp.mailfrom=campaign.example.test; "
                    "dkim=pass header.d=campaign.example.test; "
                    "dmarc=pass header.from=campaign.example.test"
                ),
            },
        })
        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual(result["classification"], "Safe")
        self.assertEqual(result["inbox_tab"], "Primary")
        self.assertEqual(result["routing_reason_code"], 'CLASSIFY_PRIMARY_DEFAULT')
        self.assertEqual(result["ml"]["spam"]["prediction"], "non-spam")
        self.assertEqual(result["ml"]["spam"]["decision_score"], -0.8)
        self.assertEqual(result["ml"]["phishing"]["prediction"], "legitimate")
        self.assertEqual(result["ml"]["phishing"]["decision_score"], -0.2)
        self.assertEqual(result["poc3_rules"], [])

    def test_api_campaign_header_footer_exception_preserves_all_review_gates(self):
        auth = (
            "mx; spf=pass smtp.mailfrom=campaign.example.test; "
            "dkim=pass header.d=campaign.example.test; "
            "dmarc=pass header.from=campaign.example.test"
        )
        base = {
            "sender": "Mailing List <digest@campaign.example.test>",
            "subject": "Message preferences",
            "body": "Unsubscribe or manage preferences using the options provided.",
            "headers": {
                "List-ID": "<updates.campaign.example.test>",
                "List-Unsubscribe": "<mailto:unsubscribe@campaign.example.test>",
                "Authentication-Results": auth,
            },
        }
        cases = [
            ("missing_footer", {"headers": {
                "List-ID": "<updates.campaign.example.test>",
                "Authentication-Results": auth,
            }, "body": ""}, "legitimate", "Safe", "Primary"),
            ("missing_campaign_header", {"headers": {
                "Authentication-Results": auth,
            }}, "legitimate", "Safe", "Primary"),
            ("unaligned_authentication", {"headers": {
                "List-ID": "<updates.campaign.example.test>",
                "List-Unsubscribe": "<mailto:unsubscribe@campaign.example.test>",
                "Authentication-Results": (
                    "mx; spf=pass smtp.mailfrom=campaign.example.test; "
                    "dkim=pass header.d=campaign.example.test; "
                    "dmarc=pass header.from=unrelated.example"
                ),
            }} , "legitimate", "Safe", "Primary"),
            ("blocking_url", {"body": base["body"] + " Details: http://untrusted.example/path"},
             "legitimate", "Safe", "Primary"),
            ("poc3_ml_phishing", {}, "phishing", "Safe", "Primary"),
            ("otp_workflow", {"body": "Your login verification code is 481923. Do not share it. " + base["body"]},
             "legitimate", "Safe", "Primary"),
        ]
        for name, changes, p3_prediction, expected_classification, expected_tab in cases:
            payload = dict(base)
            payload["headers"] = dict(base["headers"])
            payload.update(changes)
            with self.subTest(case=name):
                response = self._post_analyze_with_stubbed_models(
                    payload, p3_prediction=p3_prediction,
                )
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.get_json()["classification"], expected_classification)
                self.assertEqual(response.get_json()["inbox_tab"], expected_tab)
                self.assertNotEqual(
                    response.get_json()["routing_reason_code"],
                    "CLASSIFY_SAFE_CAMPAIGN_HEADER_FOOTER",
                )

    def test_api_campaign_header_and_footer_do_not_clear_poc2_review_without_other_evidence(self):
        response = self._post_analyze_with_stubbed_models({
            "sender": "Mailing List <digest@campaign.example.test>",
            "subject": "Message preferences",
            "body": "Unsubscribe or manage preferences using the options provided.",
            "headers": {
                "List-ID": "<updates.campaign.example.test>",
                "List-Unsubscribe": "<mailto:unsubscribe@campaign.example.test>",
                "Authentication-Results": (
                    "mx; spf=pass smtp.mailfrom=campaign.example.test; "
                    "dkim=pass header.d=campaign.example.test; "
                    "dmarc=pass header.from=campaign.example.test"
                ),
            },
        }, p2_prediction="review")
        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual(result["classification"], 'Safe')
        self.assertEqual(result["inbox_tab"], "Primary")
        self.assertEqual(result["poc2_security"]["final_prediction"], "review")

    def test_api_campaign_header_alone_does_not_route_safe(self):
        response = self._post_analyze_with_stubbed_models({
            "sender": "Notice <notice@campaign.example.test>",
            "subject": "Campaign update",
            "body": "Your campaign update is available.",
            "headers": {
                "List-ID": "<campaign.example.test>",
                "Authentication-Results": (
                    "mx; spf=pass smtp.mailfrom=campaign.example.test; "
                    "dkim=pass header.d=campaign.example.test; "
                    "dmarc=pass header.from=campaign.example.test"
                ),
            },
        }, p2_prediction="review")
        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual(result["classification"], 'Safe')
        self.assertEqual(result["inbox_tab"], "Primary")

    def test_api_unsubscribe_footer_alone_does_not_route_safe(self):
        response = self._post_analyze_with_stubbed_models({
            "sender": "Notice <notice@service.example.test>",
            "subject": "Routine update",
            "body": "Your requested update is ready. Unsubscribe here.",
            "headers": {
                "Authentication-Results": (
                    "mx; spf=pass smtp.mailfrom=service.example.test; "
                    "dkim=pass header.d=service.example.test; "
                    "dmarc=pass header.from=service.example.test"
                ),
            },
        }, p2_prediction="review")
        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual(result["classification"], 'Safe')
        self.assertEqual(result["inbox_tab"], "Primary")

    def test_api_promotional_credential_lure_remains_phishing(self):
        response = self._post_analyze_with_stubbed_models({
            "sender": "Brand Offers <offers@campaign.example.test>",
            "subject": "Weekly offer: claim 30% off",
            "body": (
                "This newsletter offers a 30% discount. Shop now and claim the offer. "
                "Provide your password to receive the discount."
            ),
            "headers": {
                "List-Unsubscribe": "<https://campaign.example.test/unsubscribe>",
                "Authentication-Results": (
                    "mx; spf=pass smtp.mailfrom=campaign.example.test; "
                    "dkim=pass header.d=campaign.example.test; "
                    "dmarc=pass header.from=campaign.example.test"
                ),
            },
        }, p3_prediction="phishing")
        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual(result["classification"], "Phishing")
        self.assertEqual(result["inbox_tab"], "Phishing")
        self.assertEqual(result["routing_reason_code"], "ROUTE_CONFIRMED_PHISHING")

    def test_api_complete_spam_conjunction_remains_spam_for_campaign(self):
        response = self._post_analyze_with_stubbed_models({
            "sender": "Bulk Offers <offers@campaign.example.test>",
            "subject": "Unrequested sale: 30% off",
            "body": (
                "You did not subscribe to this promotional offer. "
                "Shop now and claim 30% off. Unsubscribe from future mail."
            ),
            "headers": {
                "List-Unsubscribe": "<https://campaign.example.test/unsubscribe>",
                "Precedence": "bulk",
            },
        }, p2_prediction="spam", spam_evidence={
            "unsolicited_intent": True, "promotional_offer": True,
            "call_to_action": True, "bulk_distribution": True,
        })
        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual(result["classification"], "Spam")
        self.assertEqual(result["inbox_tab"], "Spam")
        self.assertEqual(result["routing_reason_code"], 'CLASSIFY_CONTEXTUAL_UNSOLICITED_BULK_SPAM')

    def test_reviewed_canara_notice_uses_review_only_policy(self):
        regression = Path(__file__).resolve().parents[1] / "src" / "pages" / "sir_poc_standalone_v2" / "user_reviewed_81_regression_only.csv"
        records = pd.read_csv(regression, dtype=str, keep_default_na=False)
        sample = records[
            records.verification_status.eq("user_reviewed_note_present")
            & records.inherited_actual_label.eq("Legitimate")
            & records.sender.str.contains(r"@canarabank\.com\b", case=False, regex=True)
        ].iloc[0]
        response = self.client.post("/api/analyze", json={
            "sender": sample.sender,
            "subject": sample.subject,
            "body": sample.body,
        })
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertTrue(payload["poc3_security"]["transaction_review_applied"])
        self.assertEqual(payload["classification"], 'Safe')
        self.assertEqual(payload["poc3_security"]["authentication_evidence"], "missing")

    def test_poc2_receives_headers_but_not_client_supplied_distribution_counts(self):
        supplied_headers = {
            "List-ID": "<campaign.example.invalid>",
            "Precedence": "bulk",
        }
        supplied_distribution = {
            "near_duplicate_count": 4,
            "distinct_recipient_count": 3,
        }
        captured = {}

        def fake_poc2(**kwargs):
            captured.update(kwargs)
            return {"prediction": "review", "original_ml_prediction": "review"}

        with patch.object(security_analysis, "_load_model", return_value=(None, "synthetic")):
            with patch.object(security_analysis, "predict_poc2_email", side_effect=fake_poc2):
                response = self.client.post("/api/analyze", json={
                    "sender": "mailer@example.invalid",
                    "subject": "Weekly update",
                    "body": "A synthetic message for the POC2 evidence pass-through test.",
                    "headers": supplied_headers,
                    "distribution_evidence": supplied_distribution,
                })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(captured["headers"], supplied_headers)
        self.assertIsNone(captured["distribution_evidence"])
        self.assertIn("inbox_tab", response.get_json())

    def test_analyze_routes_with_final_combined_context_for_same_email(self):
        p2_result = {
            "prediction": "non-spam", "original_ml_prediction": "non-spam",
            "decision_score": -0.8, "rule_code": "TRANSACTIONAL_EVENT",
            "spam_evidence": {"unsolicited_intent": False, "promotional_offer": False,
                              "call_to_action": False, "bulk_distribution": False},
        }
        p3_result = {
            "prediction": "phishing", "decision_score": 0.9,
            "model_score_strength": "high", "score_distance_from_threshold": 0.8,
        }
        captured = {}
        actual_classifier = security_analysis.classify_email

        def classifier_spy(evidence):
            captured.update(evidence)
            return actual_classifier(evidence)

        with patch.object(security_analysis, "_load_model", return_value=({"decision_threshold": -0.07}, None)):
            with patch.object(security_analysis, "_model_result", return_value=p3_result):
                with patch.object(security_analysis, "predict_poc2_email", return_value=p2_result):
                    with patch.object(security_analysis, "_category_result", return_value={"categories": [], "status": "synthetic", "error": None}):
                        with patch.object(security_analysis, "assess_transaction_review", return_value={
                            "review": True, "reason": "synthetic transaction safeguard", "authentication": "missing",
                        }):
                            with patch.object(security_analysis, "classify_email", side_effect=classifier_spy):
                                response = self.client.post("/api/analyze", json={
                                    "sender": "notice@example.test",
                                    "subject": "Synthetic payment completed",
                                    "body": "Transaction reference TEST-100. Amount USD 20.",
                                })
        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual(result["inbox_tab"], 'Primary')
        self.assertEqual(captured["poc2_result"]["spam_evidence"], p2_result["spam_evidence"])
        context = captured["security_context"]
        self.assertTrue(context["transaction_review_applied"])
        self.assertIsNone(context["preliminary_classification"])
        self.assertEqual(context["risk_score"], result["risk_score"])
        self.assertEqual(context["risk_level"], result["risk_level"])
        self.assertEqual(context["authentication"], result["authentication"])
        self.assertEqual(context["urls"], result["urls"])
        self.assertEqual(context["poc3_rules"], result["poc3_rules"])

    def test_otp_tab_override_preserves_model_outputs_and_exposes_route_reason(self):
        p2_result = {
            "prediction": "non-spam", "final_prediction": "non-spam",
            "original_ml_prediction": "non-spam", "raw_prediction": "non-spam",
            "decision_score": -0.42, "rule_applied": False, "rule_code": None,
            "spam_evidence": {"unsolicited_intent": False, "promotional_offer": False,
                              "call_to_action": False, "bulk_distribution": False},
        }
        p3_result = {"prediction": "legitimate", "decision_score": -0.27,
                     "model_score_strength": "low", "score_distance_from_threshold": 0.19}
        auth = {"Authentication-Results": (
            "mx; spf=pass smtp.mailfrom=accounts.example; "
            "dkim=pass header.d=accounts.example; dmarc=pass header.from=accounts.example"
        )}
        with patch.object(security_analysis, "_load_model", return_value=(
            {"decision_threshold": -0.07049747833462386}, None,
        )):
            with patch.object(security_analysis, "_model_result", return_value=p3_result):
                with patch.object(security_analysis, "predict_poc2_email", return_value=p2_result):
                    with patch.object(security_analysis, "_category_result", return_value={
                        "categories": [], "status": "synthetic", "error": None,
                    }):
                        with patch.object(security_analysis, "assess_transaction_review", return_value={
                            "review": False, "reason": "", "authentication": "passing",
                        }):
                            response = self.client.post("/api/analyze", json={
                                "sender": "notices@accounts.example",
                                "subject": "Sign-in verification code",
                                "body": "Your login code is 871204. Do not share it.",
                                "headers": auth,
                            })
        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual(result["inbox_tab"], "Primary")
        self.assertEqual(result["classification"], "Safe")
        self.assertEqual(result["ml"]["spam"]["decision_score"], -0.42)
        self.assertEqual(result["ml"]["phishing"]["decision_score"], -0.27)
        self.assertEqual(result["ml"]["phishing"]["prediction"], "legitimate")


    def test_poc4_runs_after_poc2_poc3_and_review_routing(self):
        order = []
        category_calls = []
        response = self._post_analyze_with_stubbed_models({
            "sender": "Bank <bank@example.test>",
            "subject": "Monthly account statement",
            "body": "Your monthly account statement is ready for review.",
        }, categories=["Finance & Bills"], category_calls=category_calls, call_order=order)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(order, ["POC2", "POC3", "Review routing", "POC4"])
        self.assertEqual(len(category_calls), 1)
        self.assertEqual(response.get_json()["categories"], ["Finance and Bills"])

    def test_safe_poc4_preserves_multiple_qualifying_categories(self):
        response = self._post_analyze_with_stubbed_models({
            "sender": "Team <team@example.test>",
            "subject": "Project update",
            "body": "The business team has a meeting tomorrow.",
        }, categories=["Business", "Customer Support"], category_status="model prediction")
        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual(result["classification"], "Safe")
        self.assertEqual(result["categories"], ["Business", "Customer Support"])

    def test_poc4_uncertain_categorization_keeps_safe_security_result(self):
        response = self._post_analyze_with_stubbed_models(
            {
                "sender": "Notice <notice@example.test>",
                "subject": "Routine update",
                "body": "A short ordinary message with no strong category evidence.",
            },
            categories=[],
            category_status="uncertain",
        )
        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual(result["classification"], "Safe")
        self.assertEqual(result["inbox_tab"], "Primary")
        self.assertEqual(result["categories"], [])
        self.assertEqual(result["ml"]["model_status"]["categorization"], "uncertain")

    def test_poc4_is_skipped_for_spam_phishing_and_review(self):
        cases = (
            ({
                "sender": "Promotions <offers@example.test>",
                "subject": "Limited-time offer on household products",
                "body": "You did not request this advertising. Save 20% on products. Shop now.",
                "headers": {
                    "List-ID": "<offers.example.test>",
                    "List-Unsubscribe": "<mailto:remove@example.test>",
                    "X-Campaign-ID": "synthetic-campaign",
                    "Precedence": "bulk",
                },
            }, "spam", {
                "unsolicited_intent": True, "promotional_offer": True,
                "call_to_action": True, "bulk_distribution": True,
            }, "Spam"),
            ({
                "sender": "Security <security@example.test>",
                "subject": "Account suspended unless you act",
                "body": "Enter your password at https://login.invalid to prevent account suspension.",
            }, "non-spam", None, "Phishing"),
            ({
                "sender": "Verification <verify@example.test>",
                "subject": "Your verification code",
                "body": "Your verification code is 483921. Enter your password to verify it.",
            }, "non-spam", None, "Review"),
        )
        for payload, p2, evidence, expected in cases:
            with self.subTest(expected=expected):
                calls = []
                response = self._post_analyze_with_stubbed_models(
                    payload, p2_prediction=p2, spam_evidence=evidence,
                    categories=["Promotions"], category_calls=calls,
                )
                self.assertEqual(response.status_code, 200)
                result = response.get_json()
                self.assertEqual(result["classification"], expected)
                self.assertEqual(result["categories"], [])
                self.assertEqual(result["ml"]["model_status"]["categorization"],
                                 "skipped_security_classification")
                self.assertEqual(calls, [])


class InboxTabRoutingTests(unittest.TestCase):
    def route(self, prediction, subject="", body="", *, headers=None, p3="legitimate", rule_code=None,
              spam_evidence=None, security_context=None, raw_prediction=None, decision_score=0.91,
              sender_address="sender@example.test"):
        test_sender_address = sender_address.rsplit("<", 1)[-1].rstrip(">").strip()
        test_sender_domain = (
            test_sender_address.rsplit("@", 1)[-1].casefold()
            if "@" in test_sender_address else "example.test"
        )
        if security_context is None:
            security_context = {
                "poc3_rules": [],
                "risk_score": 0,
                "risk_level": "low",
                "security_risk_points": 0,
                "authentication": {"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"},
                "sender_domain": test_sender_domain,
                "sender_address": sender_address,
                "sender_indicators": [],
                "sender_domain_syntax": "valid",
                "strict_authentication_alignment": True,
                "all_destinations_align": "no_clickable_links",
                "urls": [],
                "transaction_review_applied": False,
                "combined_classification": "Phishing" if p3 == "phishing" else "Legitimate",
            }
        security_context.setdefault("sender_address", sender_address)
        security_context.setdefault("attachment_count", 0)
        route_headers = dict(headers or {})
        if headers is None or headers:
            context_auth = (
                security_context.get("authentication", {})
                if isinstance(security_context, dict) else {}
            )
            context_explicitly_unknown = bool(
                isinstance(context_auth, dict)
                and any(str(context_auth.get(method) or "unknown").casefold() != "pass"
                        for method in ("spf", "dkim", "dmarc"))
            )
            if not (headers is None and context_explicitly_unknown):
                route_headers.setdefault(
                    "Authentication-Results",
                    f"mx; spf=pass smtp.mailfrom={test_sender_domain}; dkim=pass header.d={test_sender_domain}; "
                    f"dmarc=pass header.from={test_sender_domain}",
                )
        return security_analysis.assign_inbox_tab(
            poc2_result={
                "prediction": prediction,
                "final_prediction": prediction,
                "rule_applied": rule_code is not None,
                "rule_code": rule_code,
                "spam_evidence": spam_evidence if spam_evidence is not None else {
                    "unsolicited_intent": False, "promotional_offer": False,
                    "call_to_action": False, "bulk_distribution": False,
                },
                "decision_score": decision_score,
                "raw_prediction": raw_prediction or (
                    prediction if prediction in {"spam", "non-spam", "ham", "legitimate"}
                    else "non-spam"
                ),
            },
            poc3_result={"prediction": p3, "decision_score": 0.42},
            subject=subject,
            body=body,
            headers=route_headers,
            security_context=security_context,
        )

    @staticmethod
    def _strict_review_context(*, transaction_review=False, p3_rules=None, urls=None,
                               authentication=None, security_risk_points=0):
        return {
            "poc3_rules": p3_rules or [],
            "risk_score": 20 if transaction_review else 0,
            "risk_level": "low",
            "security_risk_points": security_risk_points,
            "authentication": authentication or {
                "spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned",
            },
            "sender_domain": "example.test",
            "sender_indicators": [],
            "sender_domain_syntax": "valid",
            "strict_authentication_alignment": True,
            "all_destinations_align": True if urls else "no_clickable_links",
            "urls": urls or [],
            "transaction_review_applied": transaction_review,
            "combined_classification": "Review" if transaction_review else "Suspicious",
        }

    @staticmethod
    def _ml_only_campaign_context():
        context = InboxTabRoutingTests._strict_review_context()
        context.update({
            "combined_classification": "Phishing",
            "risk_score": 20,
            "risk_level": "low",
            "security_risk_points": 0,
            "transaction_review_applied": False,
        })
        return context

    @staticmethod
    def _long_query_context(*, indicators=None, https=True, p3_rules=None, p3="legitimate",
                            authentication=None, transaction_review=False, credential_request=False):
        return {
            "poc3_rules": p3_rules or [],
            "risk_score": 8,
            "risk_level": "low",
            "security_risk_points": 8,
            "authentication": authentication or {
                "spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned",
            },
            "sender_indicators": [],
            "sender_domain": "example.test",
            "sender_domain_syntax": "valid",
            "strict_authentication_alignment": False,
            "all_destinations_align": True,
            "urls": [{
                "destination": "https://links.example.test/click?utm_source=mail&campaign=long-query-value",
                "https": https,
                "clickable": True,
                "indicators": indicators if indicators is not None else ["URL has an unusually long query string"],
            }],
            "transaction_review_applied": transaction_review,
            "credential_request": credential_request,
            "combined_classification": "Suspicious" if p3 == "phishing" else "Legitimate",
        }

    def _stage4_case(self, *, final_prediction="non-spam"):
        context = self._strict_review_context()
        context.update({
            "combined_classification": "Legitimate",
            "transaction_review_applied": False,
            "security_risk_points": 0,
            "risk_score": 0,
        })
        p2 = {
            "prediction": "non-spam",
            "final_prediction": final_prediction,
            "raw_prediction": "non-spam",
            "spam_evidence": {
                "unsolicited_intent": False,
                "promotional_offer": False,
                "call_to_action": False,
                "bulk_distribution": False,
            },
        }
        headers = {"Authentication-Results": (
            "mx; spf=pass smtp.mailfrom=example.test; "
            "dkim=pass header.d=example.test; dmarc=pass header.from=example.test"
        )}
        return p2, context, headers

    def test_stage4_safe_primary_guard_returns_primary_with_exact_reason(self):
        p2, context, headers = self._stage4_case()
        result = security_analysis.assign_inbox_tab(
            poc2_result=p2,
            poc3_result={"prediction": "legitimate", "decision_score": -0.2},
            subject="A quick note",
            body="Thanks for your message. Talk soon.",
            headers=headers,
            security_context=context,
        )
        self.assertEqual(result, "Primary")
        self.assertEqual(context["routing_reason_code"], 'CLASSIFY_PRIMARY_CONTEXTUAL_PURPOSE')

    def test_stage4_failed_safe_primary_guard_fails_closed_to_review(self):
        # Invalid final POC2 state is not itself a Stage 3 admission reason;
        # it makes only the Stage 4 guard fail and exercises its fallback.
        p2, context, headers = self._stage4_case(final_prediction="unrecognized")
        result = security_analysis.assign_inbox_tab(
            poc2_result=p2,
            poc3_result={"prediction": "legitimate", "decision_score": -0.2},
            headers=headers,
            security_context=context,
        )
        self.assertEqual(result, 'Primary')
        self.assertEqual(context["routing_reason_code"], "CLASSIFY_PRIMARY_DEFAULT")

    def test_unknown_sender_discount_campaign_review_routes_to_promotions(self):
        self.assertEqual(self.route(
            "review", "Limited-time 25% discount", "Shop now to see the collection.",
            headers={
                "List-Unsubscribe": "<https://example.test/unsubscribe>",
                "Authentication-Results": (
                    "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
                    "dmarc=pass header.from=example.test"
                ),
            },
        ), "Primary")

    def test_brand_agnostic_campaign_uses_same_promotion_evidence(self):
        self.assertEqual(self.route(
            "review", "Special offer on home goods", "Browse our collection and save 20%.",
            headers={
                "Precedence": "bulk",
                "Authentication-Results": (
                    "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
                    "dmarc=pass header.from=example.test"
                ),
            },
        ), "Primary")

    def test_service_acquisition_campaign_review_routes_to_promotions(self):
        self.assertEqual(self.route(
            "review", "A ride credit for new members",
            "New riders receive a $10 ride credit. Sign up today to claim this discount.",
        ), "Primary")

    def test_membership_upsell_review_routes_to_promotions(self):
        self.assertEqual(self.route(
            "review", "Save 20% on membership", "Upgrade today to claim the discount.",
        ), "Primary")

    def test_shipping_updates_remain_primary_with_or_without_marketing_footer(self):
        headers = {"List-Unsubscribe": "<https://example.test/unsubscribe>"}
        self.assertEqual(self.route(
            "review", "Package out for delivery",
            "Your parcel is out for delivery. Tracking ID: ZXCV1234.",
            headers=headers,
        ), "Primary")
        self.assertEqual(self.route(
            "review", "Package delivered", "Your package was delivered this afternoon.",
            headers=headers,
        ), 'Primary')

    def test_shipping_update_for_poc2_non_spam_routes_primary_even_with_bulk_header(self):
        self.assertEqual(self.route(
            "non-spam", "Order dispatched", "Your order was dispatched. AWB: TRACK12345.",
            headers={"Precedence": "bulk", "List-Unsubscribe": "<https://example.test/u>"},
            rule_code="TRANSACTIONAL_EVENT",
        ), "Primary")

    def test_corroborated_payment_or_upi_receipt_routes_primary(self):
        self.assertEqual(self.route(
            "review", "UPI transaction successful",
            "Your UPI transaction was successful. Reference number 123456789.",
        ), "Primary")

    def test_purchase_receipt_for_poc2_non_spam_routes_primary(self):
        self.assertEqual(self.route(
            "non-spam", "Purchase receipt", "Receipt for your purchase. Amount INR 250.",
            headers={"List-Unsubscribe": "<https://example.test/u>"},
            rule_code="TRANSACTIONAL_EVENT",
        ), "Primary")

    def test_corroborated_renewal_invoice_routes_primary_despite_bulk_headers(self):
        self.assertEqual(self.route(
            "review", "Subscription renewal processed",
            "Your subscription renewal was confirmed. Invoice amount: INR 499.",
            headers={"Precedence": "bulk", "List-Unsubscribe": "<https://example.test/u>"},
        ), "Primary")

    def test_otp_and_account_verification_remain_review(self):
        self.assertEqual(self.route(
            "review", "Verify account email", "Your one-time password is 123456.",
            rule_code="ACCOUNT_VERIFICATION",
        ), "Primary")

    def test_corroborated_certificate_notification_routes_primary(self):
        self.assertEqual(self.route(
            "review", "Your course certificate is ready",
            "Your certificate is available to download.", rule_code="CERTIFICATE_NOTIFICATION",
        ), "Primary")

    def test_personal_email_with_casual_discount_is_not_promotional(self):
        self.assertEqual(self.route(
            "review", "Dinner plans", "I found a discount for the restaurant we discussed.",
        ), "Primary")

    def test_general_non_spam_email_routes_to_primary(self):
        self.assertEqual(self.route(
            "non-spam", "A note about next week", "Thanks for your message. Talk soon.",
        ), "Primary")

    def test_single_weak_promotional_cue_does_not_route_to_promotions(self):
        self.assertEqual(self.route(
            "non-spam", "A special offer", "Just sharing a note with you.",
        ), 'Primary')

    def test_bulk_header_and_bare_discount_word_are_not_enough(self):
        self.assertEqual(self.route(
            "non-spam", "A discount mentioned in passing", "A note for your records.",
            headers={"List-Unsubscribe": "<https://example.test/u>"},
        ), 'Primary')

    def test_repeated_variations_of_one_offer_signal_are_not_two_cues(self):
        self.assertEqual(self.route(
            "non-spam", "Discounts and more discounts", "Sale, sale, sale.",
        ), 'Primary')

    def test_bulk_header_and_clear_promotional_cta_route_to_promotions(self):
        self.assertEqual(self.route(
            "review", "Browse our latest items", "Shop now to see the new collection.",
            headers={"List-Unsubscribe": "<https://example.test/u>"},
        ), "Primary")

    def test_bulk_header_plus_newsletter_intent_routes_review_to_promotions(self):
        self.assertEqual(self.route(
            "review", "Weekly digest", "This newsletter shares the latest community updates.",
            headers={"List-Unsubscribe": "<https://example.test/u>"},
        ), "Primary")

    def test_newsletter_with_incomplete_spam_evidence_stays_review(self):
        self.assertEqual(self.route(
            "review", "Weekly digest", "This newsletter shares the latest community updates.",
            spam_evidence={"bulk_distribution": True},
        ), 'Primary')

    def test_bulk_header_does_not_make_corroborated_account_notice_promotional(self):
        self.assertEqual(self.route(
            "non-spam", "Monthly account status", "Your account activity report is ready.",
            headers={"Precedence": "bulk"},
        ), "Primary")

    def test_poc2_spam_has_priority_over_promotions(self):
        self.assertEqual(self.route(
            "spam", "50% off - shop now", "Limited-time discount.",
            headers={"List-Unsubscribe": "<https://example.test/u>"},
            spam_evidence={"unsolicited_intent": True, "promotional_offer": True,
                           "call_to_action": True, "bulk_distribution": True},
        ), "Spam")

    def test_unclear_purpose_uses_primary_fallback(self):
        context = self._strict_review_context()
        self.assertEqual(self.route(
            "review", "Routine notice", "Your requested update is ready.",
            security_context=context,
        ), 'Primary')
        self.assertEqual(context.get("routing_reason_code"), "CLASSIFY_PRIMARY_DEFAULT")

    def test_poc2_non_spam_without_promotion_defaults_to_primary(self):
        self.assertEqual(self.route(
            "non-spam", "Account status notice", "The account has been suspended.",
        ), 'Primary')

    def test_campaign_header_and_unsubscribe_footer_route_non_spam_to_promotions(self):
        cases = [
            (
                {"List-Unsubscribe": "<https://example.test/unsubscribe>"},
                "Weekly product newsletter",
                "This weekly newsletter highlights new arrivals. Unsubscribe here.",
            ),
            (
                {"List-ID": "<updates.example.test>"},
                "A new product announcement",
                "Manage preferences to choose which updates you receive.",
            ),
            (
                {"Feedback-ID": "campaign:example"},
                "Monthly newsletter for new arrivals",
                "To opt out of future updates, use the unsubscribe link.",
            ),
        ]
        for headers, subject, body in cases:
            with self.subTest(header=next(iter(headers))):
                self.assertEqual(
                    self.route("non-spam", subject, body, headers=headers),
                    "Primary",
                )

    def test_campaign_header_and_preference_footer_without_offer_route_to_promotions(self):
        self.assertEqual(self.route(
            "non-spam", "A feature announcement",
            "Manage preferences for future product announcements.",
            headers={"List-ID": "<announcements.example.test>"},
        ), "Primary")

    def test_campaign_header_footer_and_independent_content_get_specific_safe_rule(self):
        context = self._strict_review_context()
        self.assertEqual(self.route(
            "review", "Weekly newsletter: seasonal collection",
            "This newsletter presents a seasonal collection with 20% off. "
            "Shop now to explore the offers. Unsubscribe or manage preferences here.",
            headers={"List-Unsubscribe": "<https://example.test/unsubscribe>"},
            spam_evidence={
                "unsolicited_intent": False, "promotional_offer": True,
                "call_to_action": True, "bulk_distribution": False,
            },
            security_context=context,
        ), "Primary")
        self.assertEqual(
            context["routing_reason_code"], 'CLASSIFY_PRIMARY_CORROBORATED_CAMPAIGN',
        )

    def test_campaign_header_footer_and_single_cta_do_not_establish_campaign_purpose(self):
        self.assertEqual(self.route(
            "review", "Routine campaign update",
            "Shop now. Unsubscribe here.",
            headers={"List-ID": "<updates.example.test>"},
        ), 'Primary')

    def test_campaign_rule_does_not_clear_missing_authentication_or_security_flags(self):
        campaign = "Weekly newsletter: 20% off. Shop now and unsubscribe from future updates."
        headers = {
            "List-ID": "<weekly.example.test>",
            "Authentication-Results": "",
        }
        unknown_auth = self._strict_review_context(authentication={
            "spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown",
        })
        self.assertEqual(self.route(
            "review", "Weekly newsletter", campaign, headers=headers,
            security_context=unknown_auth,
        ), 'Primary')
        rule_context = self._strict_review_context(p3_rules=[{
            "id": "POC3_R2", "reason": "synthetic unresolved link mismatch",
        }])
        self.assertEqual(self.route(
            "review", "Weekly newsletter", campaign,
            headers={"List-ID": "<weekly.example.test>"},
            security_context=rule_context,
        ), "Primary")

    def test_corroborated_service_and_academic_work_rules_have_distinct_reason_ids(self):
        service_context = self._strict_review_context()
        self.assertEqual(self.route(
            "non-spam", "Payment completed",
            "Your payment was completed. Transaction reference TX-482910. Amount INR 1,200.",
            security_context=service_context,
        ), "Primary")
        self.assertEqual(
            service_context["routing_reason_code"], 'CLASSIFY_PRIMARY_FINANCIAL_CONTEXT',
        )

        academic_context = self._strict_review_context()
        self.assertEqual(self.route(
            "non-spam", "Examination schedule published",
            "The examination schedule is published for the course. The exam is in room A-103.",
            security_context=academic_context,
        ), "Primary")
        self.assertEqual(
            academic_context["routing_reason_code"], "CLASSIFY_PRIMARY_CONTEXTUAL_PURPOSE",
        )

    def test_contextual_purpose_vocabulary_requires_event_and_independent_detail(self):
        statement_context = self._strict_review_context()
        self.assertEqual(self.route(
            "non-spam", "Monthly bank statement available",
            "Your bank statement is ready for the statement period ending 30 June. "
            "The account balance is INR 12,450.",
            security_context=statement_context,
        ), "Primary")
        self.assertEqual(
            statement_context["routing_reason_code"],
            'CLASSIFY_PRIMARY_FINANCIAL_CONTEXT',
        )

        shipment_context = self._strict_review_context()
        self.assertEqual(self.route(
            "non-spam", "Shipment dispatched",
            "Your shipment was dispatched. Tracking number PKG-48291. "
            "Expected delivery date 30 June.",
            security_context=shipment_context,
        ), "Primary")
        self.assertEqual(
            shipment_context["routing_reason_code"],
            "CLASSIFY_PRIMARY_CONTEXTUAL_PURPOSE",
        )

    def test_purpose_keywords_alone_do_not_clear_uncorroborated_or_suspicious_messages(self):
        # Generic financial wording is not an event or transaction reference.
        weak_context = self._strict_review_context()
        self.assertEqual(self.route(
            "review", "Bank account information",
            "Review your bank account information at the secure link.",
            security_context=weak_context,
        ), 'Primary')
        self.assertEqual(
            weak_context["routing_reason_code"], "CLASSIFY_PRIMARY_DEFAULT",
        )

        # A real event phrase cannot override an independent POC3 rule warning.
        warning_context = self._strict_review_context(p3_rules=[{
            "id": "POC3_R2", "reason": "synthetic unresolved destination warning",
        }])
        self.assertEqual(self.route(
            "non-spam", "Monthly bank statement available",
            "Your bank statement is ready for the statement period ending 30 June. "
            "Enter your password at the secure link to view it.",
            security_context=warning_context,
        ), "Primary")

        # A confirmed phishing rule takes priority over the same legitimate-looking context.
        phishing_context = self._strict_review_context(p3_rules=[{
            "id": "POC3_R5", "reason": "synthetic confirmed deception",
        }])
        self.assertEqual(self.route(
            "non-spam", "Bank statement available",
            "Your bank statement is ready for the statement period ending 30 June. "
            "Enter your password at the secure link to view it.",
            p3="phishing", security_context=phishing_context,
        ), "Phishing")

    def test_expanded_subscriber_campaign_vocabulary_still_requires_campaign_evidence(self):
        campaign_context = self._strict_review_context()
        self.assertEqual(self.route(
            "non-spam", "Members-only deals this week",
            "This week's members-only offers include new arrivals. "
            "Browse the collection and manage email preferences here.",
            headers={"List-ID": "<weekly.example.test>"},
            security_context=campaign_context,
        ), "Primary")
        self.assertEqual(
            campaign_context["routing_reason_code"],
            'CLASSIFY_PRIMARY_CORROBORATED_CAMPAIGN',
        )

        missing_header_context = self._strict_review_context()
        self.assertEqual(self.route(
            "review", "Members-only updates",
            "Manage email preferences to receive future updates.",
            security_context=missing_header_context,
        ), "Primary")

    def test_routine_account_rule_requires_clear_destination_and_no_credentials(self):
        context = self._strict_review_context()
        self.assertEqual(self.route(
            "non-spam", "Account activity notification",
            "Your account activity was verified and the profile update is complete.",
            security_context=context,
        ), "Primary")
        self.assertEqual(
            context["routing_reason_code"], 'CLASSIFY_PRIMARY_CONTEXTUAL_PURPOSE',
        )

        blocked_context = self._strict_review_context()
        blocked_context["credential_request"] = True
        self.assertEqual(self.route(
            "non-spam", "Account verification required",
            "Enter your password to complete the account verification.",
            security_context=blocked_context,
        ), "Primary")

    def test_bank_receipt_with_campaign_header_and_footer_stays_primary(self):
        self.assertEqual(self.route(
            "non-spam", "Payment completed",
            "Your payment was completed. Reference number TX-482910. Amount INR 2,400. "
            "Unsubscribe from non-transactional updates.",
            headers={"List-Unsubscribe": "<https://example.test/unsubscribe>"},
        ), "Primary")

    def test_upi_notification_with_campaign_header_and_footer_stays_primary(self):
        self.assertEqual(self.route(
            "non-spam", "UPI transfer successful",
            "Your UPI transfer was successful. Reference number UPI-734921. "
            "Amount INR 850. Manage preferences for other notices.",
            headers={"List-ID": "<notices.example.test>"},
        ), "Primary")

    def test_otp_verification_with_campaign_header_and_footer_stays_review(self):
        self.assertEqual(self.route(
            "non-spam", "Your account verification code",
            "Your one-time verification code is 654321. It expires in five minutes. "
            "Unsubscribe from optional updates.",
            headers={"Feedback-ID": "account-notice:example"},
            rule_code="ACCOUNT_VERIFICATION",
        ), "Primary")

    def test_academic_notice_with_campaign_header_and_footer_stays_primary(self):
        self.assertEqual(self.route(
            "non-spam", "Exam schedule published",
            "Your examination is scheduled on 10 May 2026 at room A-103. "
            "Manage preferences for other notices.",
            headers={"List-ID": "<institution.example.test>"},
        ), "Primary")

    def test_campaign_header_without_footer_does_not_trigger_promotions(self):
        self.assertEqual(self.route(
            "non-spam", "A routine product update", "The update is available in your account.",
            headers={"List-ID": "<updates.example.test>"},
        ), 'Primary')

    def test_footer_without_campaign_header_does_not_trigger_promotions(self):
        self.assertEqual(self.route(
            "non-spam", "A routine update", "Unsubscribe from these non-marketing notices.",
        ), 'Primary')

    def test_campaign_header_and_footer_do_not_override_poc2_spam(self):
        self.assertEqual(self.route(
            "spam", "A routine campaign update", "Unsubscribe here.",
            headers={"List-ID": "<campaign.example.test>"},
            spam_evidence={
                "unsolicited_intent": True, "promotional_offer": True,
                "call_to_action": True, "bulk_distribution": True,
            },
        ), "Spam")

    def test_poc3_ml_only_and_campaign_footer_without_promo_content_remains_review(self):
        self.assertEqual(self.route(
            "non-spam", "A routine campaign update", "Unsubscribe here.",
            headers={"List-ID": "<campaign.example.test>"}, p3="phishing",
        ), 'Primary')

    def test_missing_authentication_with_url_security_concern_stays_review(self):
        context = self._strict_review_context(
            authentication={"spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown"},
            urls=[{
                "destination": "http://unsafe.example.test/action", "https": False,
                "clickable": True, "indicators": ["URL does not use HTTPS"],
            }],
            security_risk_points=5,
        )
        context.update({
            "combined_classification": "Legitimate",
            "strict_authentication_alignment": False,
            "transaction_review_applied": False,
        })
        self.assertEqual(self.route(
            "non-spam", "A routine product update", "Unsubscribe from future updates.",
            headers={"List-ID": "<updates.example.test>"}, security_context=context,
        ), 'Primary')

    def test_ambiguous_poc2_review_is_not_overridden_by_header_and_footer(self):
        self.assertEqual(self.route(
            "review", "A routine update", "Manage preferences for this message.",
            headers={"List-ID": "<updates.example.test>"},
        ), 'Primary')

    def test_poc3_ml_only_promotional_prediction_resolves_with_independent_cues(self):
        self.assertEqual(self.route(
            "non-spam", "50% off - shop now", "Special discount. Shop now.", p3="phishing",
        ), "Primary")

    def test_poc3_phishing_precedes_poc2_spam(self):
        self.assertEqual(self.route(
            "spam", "Unsolicited 50% off", "Shop now.", p3="phishing",
        ), 'Primary')

    def test_corroborated_campaign_resolves_poc2_review_and_poc3_ml_only_prediction(self):
        self.assertEqual(self.route(
            "review", "Newsletter: 20% off", "Shop now for the discount.",
            headers={"List-Unsubscribe": "<https://example.test/u>"}, p3="phishing",
        ), "Primary")

    def test_poc2_promotion_uncertainty_without_independent_risk_is_not_review(self):
        p2 = {
            "prediction": "review", "final_prediction": "review", "decision_score": 0.12,
            "raw_prediction": "spam", "rule_code": "PROMOTIONAL_UNCERTAIN",
            "spam_evidence": {"promotional_offer": True, "call_to_action": True,
                              "bulk_distribution": False, "unsolicited_intent": False},
        }
        original = {key: (value.copy() if isinstance(value, dict) else value) for key, value in p2.items()}
        context = {
            "poc3_rules": [], "risk_score": 0, "risk_level": "low", "security_risk_points": 0,
            "authentication": {"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"},
            "sender_domain": "example.test",
            "sender_indicators": [], "sender_domain_syntax": "valid",
            "strict_authentication_alignment": True, "all_destinations_align": "no_clickable_links",
            "urls": [], "transaction_review_applied": False, "combined_classification": "Legitimate",
        }
        tab = security_analysis.assign_inbox_tab(
            poc2_result=p2, poc3_result={"prediction": "legitimate"},
            subject="25% discount", body="Shop now for the offer.",
            headers={
                "List-Unsubscribe": "<https://example.test/unsubscribe>",
                "Authentication-Results": (
                    "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
                    "dmarc=pass header.from=example.test"
                ),
            },
            security_context=context,
        )
        self.assertEqual(tab, "Primary")
        self.assertNotEqual(
            context["routing_reason_code"], "ROUTE_POC2_PROMOTIONAL_UNCERTAINTY"
        )
        self.assertEqual(p2, original)

    def test_rule_based_credential_threat_precedes_transaction_and_poc2_non_spam(self):
        self.assertEqual(self.route(
            "non-spam", "UPI debited", "Send us your OTP immediately.",
            rule_code="TRANSACTIONAL_EVENT",
            security_context={
                "poc3_rules": [{"id": "POC3_R4", "reason": "synthetic credential lure"}],
                "combined_classification": "Review", "transaction_review_applied": True,
                "risk_score": 40, "risk_level": "medium", "security_risk_points": 30,
                "authentication": {"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"},
                "sender_indicators": [], "urls": [],
            },
        ), "Phishing")

    def test_uncorroborated_brand_domain_warning_is_review_before_transactional_route(self):
        self.assertEqual(self.route(
            "non-spam", "Payment completed", "Reference TX-8452. Amount USD 20.",
            rule_code="TRANSACTIONAL_EVENT",
            security_context={
                "poc3_rules": [], "combined_classification": "Review",
                "transaction_review_applied": False, "risk_score": 20, "risk_level": "low",
                "security_risk_points": 20,
                "authentication": {"spf": "fail", "dkim": "fail", "dmarc": "fail", "alignment": "mismatch"},
                "sender_indicators": ["Message claims example identity but sender domain is unrelated.test"],
                "urls": [],
            },
        ), 'Primary')

    def test_transaction_review_applied_routes_review_before_purpose_or_promotions(self):
        self.assertEqual(self.route(
            "non-spam", "Payment successful", "Your transaction is complete. Shop now for 20% off.",
            rule_code="TRANSACTIONAL_EVENT",
            security_context={
                "poc3_rules": [], "combined_classification": "Review",
                "transaction_review_applied": True, "risk_score": 0, "risk_level": "low",
                "security_risk_points": 0,
                "authentication": {"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"},
                "sender_indicators": [], "urls": [],
            },
        ), 'Primary')

    def test_clean_authenticated_transaction_routes_primary(self):
        self.assertEqual(self.route(
            "non-spam", "Payment completed", "Transaction reference TX-8452. Amount INR 250.",
            rule_code="TRANSACTIONAL_EVENT",
        ), "Primary")

    def test_clean_campaign_routes_poc2_review_to_promotions(self):
        self.assertEqual(self.route(
            "review", "Weekly product newsletter", "Explore the new collection and shop now.",
            headers={"List-Unsubscribe": "<https://example.test/unsubscribe>"},
        ), "Primary")

    def test_marketing_headers_cover_list_feedback_campaign_and_precedence_forms(self):
        content = ("Weekly newsletter: a flash sale with 25% off. "
                   "Shop now to explore new arrivals.")
        for header, value in (
            ("List-Unsubscribe-Post", "List-Unsubscribe=One-Click"),
            ("Feedback-ID", "campaign:mailer:tenant"),
            ("Precedence", "list"),
            ("List-ID", "<weekly.example.test>"),
            ("X-Campaign-ID", "campaign-42"),
        ):
            with self.subTest(header=header):
                self.assertEqual(self.route(
                    "review", "Weekly newsletter: 25% off", content,
                    headers={header: value},
                ), "Primary")

    def test_newsletter_without_unsubscribe_needs_independent_content_cues(self):
        self.assertEqual(self.route(
            "review", "Weekly reading digest",
            "This issue features curated picks. You are receiving this email because you requested the digest.",
        ), "Primary")

    def test_broadcast_sender_role_and_footer_without_marketing_content_is_not_promotions(self):
        self.assertEqual(self.route(
            "non-spam", "Weekly email preferences", "Manage preferences or unsubscribe from product updates.",
            sender_address="offers@unknownbrand.com",
        ), 'Primary')

    def test_primary_fallback_promotes_header_backed_campaign_with_content(self):
        self.assertEqual(self.route(
            "non-spam", "A new collection for this week",
            "Explore the new collection and browse the latest items.",
            headers={"X-Campaign-ID": "synthetic-42"},
        ), "Primary")

    def test_primary_fallback_promotes_two_independent_content_categories(self):
        # Footer + offer are separate cue categories; no list header is needed.
        self.assertEqual(self.route(
            "non-spam", "A seasonal update",
            "View in browser. Save 15% off selected items this week.",
        ), "Primary")

    def test_campaign_content_without_list_unsubscribe_can_route_promotions(self):
        self.assertEqual(self.route(
            "non-spam", "Weekly product newsletter",
            "This newsletter features new arrivals. Upgrade now to explore the collection.",
            headers={"Authentication-Results": (
                "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
                "dmarc=pass header.from=example.test"
            )},
        ), "Primary")

    def test_dedicated_marketing_sender_without_content_or_footer_stays_primary(self):
        self.assertEqual(self.route(
            "non-spam", "Requested account information",
            "The document you requested is attached for your records.",
            sender_address="offers@unknownbrand.com",
        ), 'Primary')

    def test_campaign_header_without_promotional_content_stays_primary(self):
        self.assertEqual(self.route(
            "non-spam", "Routine document update",
            "The requested document is ready for your records.",
            headers={"List-ID": "<weekly.example.test>"},
        ), 'Primary')

    def test_two_offer_cues_from_same_category_are_not_independent(self):
        self.assertEqual(self.route(
            "non-spam", "Sale and discount update",
            "A coupon and cashback offer are available for a limited discount.",
        ), 'Primary')

    def test_receipt_footer_and_offer_words_keep_transactional_primary_purpose(self):
        self.assertEqual(self.route(
            "non-spam", "Payment received: receipt TX-48321",
            "Your payment was received. Reference TX-48321. Amount INR 725. "
            "A promotional offer is listed below. Unsubscribe from updates.",
            headers={"List-Unsubscribe": "<https://example.test/u>"},
            rule_code="TRANSACTIONAL_EVENT",
        ), "Primary")

    def test_primary_fallback_does_not_clear_poc3_phishing_or_url_conflict(self):
        self.assertEqual(self.route(
            "non-spam", "Weekly newsletter: special offer",
            "Save 20%. Shop now. View in browser.", p3="phishing",
        ), "Primary")
        self.assertEqual(self.route(
            "non-spam", "Weekly newsletter: special offer",
            "Save 20%. Shop now. View in browser.",
            security_context={
                "poc3_rules": [], "combined_classification": "Suspicious",
                "transaction_review_applied": False, "risk_score": 10,
                "risk_level": "low", "security_risk_points": 8,
                "authentication": {"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"},
                "sender_domain": "example.test", "sender_address": "offers@example.test",
                "sender_indicators": [], "sender_domain_syntax": "valid",
                "strict_authentication_alignment": True, "all_destinations_align": False,
                "urls": [{"destination": "http://short.test/x", "https": False,
                          "indicators": ["URL does not use HTTPS"]}],
            },
        ), 'Primary')

    def test_missing_authentication_with_poc3_ml_phishing_routes_review(self):
        context = {
            "poc3_rules": [], "combined_classification": "Suspicious",
            "transaction_review_applied": False, "risk_score": 20,
            "risk_level": "low", "security_risk_points": 0,
            "authentication": {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown"},
            "sender_domain": "example.test", "sender_address": "newsletter@example.test",
            "sender_indicators": [], "sender_domain_syntax": "valid",
            "strict_authentication_alignment": False,
            "all_destinations_align": "no_clickable_links", "urls": [],
        }
        self.assertEqual(self.route(
            "non-spam", "Weekly newsletter: 25% off",
            "This issue features a seasonal sale. Shop now and view in browser.",
            p3="phishing", headers={}, security_context=context,
        ), 'Primary')

    def test_confirmed_security_conflict_keeps_phishing_for_genuine_promotion(self):
        self.assertEqual(self.route(
            "non-spam", "Newsletter reward: 25% off",
            "Save 25%. Shop now. Unsubscribe here. Enter your password to claim.",
            headers={"List-Unsubscribe": "<https://example.test/u>"},
            security_context={
                "poc3_rules": [{"id": "POC3_R4", "reason": "synthetic credential request"}],
                "combined_classification": "Phishing", "transaction_review_applied": False,
                "risk_score": 70, "risk_level": "high", "security_risk_points": 30,
                "authentication": {"spf": "fail", "dkim": "fail", "dmarc": "fail", "alignment": "mismatch"},
                "sender_domain": "example.test", "sender_address": "offers@example.test",
                "sender_indicators": [], "sender_domain_syntax": "valid",
                "urls": [],
            },
        ), "Phishing")

    def test_poc3_confirmed_high_risk_overrides_promotional_and_service_purpose(self):
        cases = (
            ("campaign", "Weekly newsletter: seasonal offer",
             "This issue has a seasonal collection and a discount. Shop now. Unsubscribe.",
             {"List-ID": "<weekly.example.test>",
              "List-Unsubscribe": "<https://example.test/unsubscribe>"}),
            ("service", "Payment completed",
             "Your payment was completed. Reference TX-492701. Amount INR 750.", None),
        )
        for label, subject, body, headers in cases:
            with self.subTest(purpose=label):
                context = self._strict_review_context(
                    p3_rules=[{"id": "POC3_R5", "reason": "synthetic confirmed phishing evidence"}],
                )
                context.update({
                    "confirmed_phishing_evidence": True,
                    "risk_level": "critical",
                    "risk_score": 92,
                    "combined_classification": "Phishing",
                })
                self.assertEqual(self.route(
                    "non-spam", subject, body, headers=headers,
                    p3="phishing", security_context=context,
                ), "Phishing")

    def test_poc3_prediction_and_high_aggregate_risk_without_confirmation_is_not_phishing(self):
        context = self._strict_review_context(
            p3_rules=[{"id": "POC3_R3", "reason": "synthetic weak sender-context signal"}],
        )
        context.update({
            "confirmed_phishing_evidence": False,
            "confirmed_credential_harvesting": False,
            "risk_level": "critical",
            "risk_score": 90,
            "combined_classification": "Phishing",
        })
        self.assertEqual(self.route(
            "non-spam", "Weekly newsletter: new features",
            "Read this issue for product updates. Manage preferences or unsubscribe.",
            headers={"List-ID": "<weekly.example.test>",
                     "List-Unsubscribe": "<https://example.test/unsubscribe>"},
            p3="phishing", security_context=context,
        ), "Primary")

    def test_poc3_uncertainty_preserves_sensitive_otp_review_policy(self):
        context = self._ml_only_campaign_context()
        context.update({
            "risk_level": "high",
            "risk_score": 68,
            "confirmed_phishing_evidence": False,
            "confirmed_credential_harvesting": False,
        })
        self.assertEqual(self.route(
            "non-spam", "Verification code",
            "Your verification code is 593184. The transaction workflow requests your UPI PIN.",
            p3="phishing", security_context=context,
        ), "Review")

    def test_poc3_priority_gate_preserves_legitimate_purpose_categories(self):
        cases = (
            ("banking", "Account debit alert",
             "Your account was debited. Reference TX-483921. Amount INR 450.", "non-spam"),
            ("transaction", "Order confirmed",
             "Order reference ORD-2301 is confirmed. Your purchase is complete.", "non-spam"),
            ("subscription", "Subscription renewed",
             "Your subscription renewed. Invoice reference INV-9231. Amount INR 499.", "non-spam"),
            ("registration", "Registration reminder",
             "Complete your driver registration profile. Your application is pending.", "non-spam"),
            ("promotion", "Weekly newsletter: new arrivals",
             "This issue features a seasonal collection. Shop now and manage preferences.", "non-spam"),
            ("academic", "Assignment submission received",
             "Your course submission was received for the current semester.", "non-spam"),
            ("work", "Project meeting update",
             "The project meeting is confirmed. Please review the attached agenda.", "non-spam"),
            ("personal", "Following up on our conversation",
             "Thanks for your message. I will call you this evening.", "non-spam"),
        )
        for label, subject, body, p2 in cases:
            with self.subTest(purpose=label):
                self.assertEqual(self.route(p2, subject, body, p3="legitimate"), "Primary")

    def test_unaffirmed_poc3_r4_alone_does_not_force_review_or_phishing(self):
        context = self._strict_review_context(
            p3_rules=[{"id": "POC3_R4", "reason": "synthetic credential evidence"}],
        )
        context.update({
            "credential_request": False,
            "credential_request_affirmative": False,
            "combined_classification": "Suspicious",
        })
        self.assertEqual(self.route(
            "non-spam", "Routine service notice", "A routine account update is available.",
            security_context=context,
        ), 'Primary')
        self.assertEqual(context.get("routing_reason_code"), "CLASSIFY_PRIMARY_CONTEXTUAL_PURPOSE")

    def test_missing_authentication_does_not_clear_campaign_review(self):
        context = {
            "poc3_rules": [], "combined_classification": "Legitimate",
            "transaction_review_applied": False, "risk_score": 0, "risk_level": "low",
            "security_risk_points": 0,
            "authentication": {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown"},
            "sender_indicators": [], "sender_domain_syntax": "valid",
            "strict_authentication_alignment": False, "all_destinations_align": "no_clickable_links",
            "urls": [],
        }
        self.assertEqual(self.route(
            "review", "Monthly product newsletter", "Explore the new collection and shop now.",
            headers={"List-Unsubscribe": "<https://example.test/u>"},
            p3="legitimate", security_context=context,
        ), 'Primary')
        self.assertEqual(context["authentication"]["dmarc"], "unknown")

    def test_natural_offer_and_cta_variants_route_only_with_campaign_support(self):
        self.assertEqual(self.route(
            "review", "Flash sale: Flat Γé╣500 off plus cashback",
            "Use the voucher for free shipping. Buy one get one; redeem now.",
            headers={"Feedback-ID": "campaign:sender:tenant"},
        ), "Primary")
        self.assertEqual(self.route(
            "review", "Claim a discount", "Shop now for the deal.",
        ), "Primary")

    def test_poc3_ml_only_positive_campaign_needs_stronger_corrobation(self):
        uncertain = {
            "poc3_rules": [], "combined_classification": "Suspicious",
            "transaction_review_applied": False, "risk_score": 20, "risk_level": "low",
            "security_risk_points": 0,
            "authentication": {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown"},
            "sender_indicators": [], "sender_domain_syntax": "valid",
            "strict_authentication_alignment": False, "all_destinations_align": "no_clickable_links",
            "urls": [],
        }
        # A lone ML alert plus an isolated offer is still unresolved.
        self.assertEqual(self.route(
            "review", "A discount for you", "Shop now.", p3="phishing",
            security_context=uncertain,
        ), 'Primary')

        # A model-only phishing prediction cannot set the final classification.
        # with strict authentication plus both campaign/list and footer
        # evidence, independent promotional content, and no POC2 spam signal.
        safe_context = self._ml_only_campaign_context()
        self.assertEqual(self.route(
            "non-spam", "Weekly newsletter: 25% off",
            "This issue features a seasonal collection. Shop now and save 25%. "
            "Manage preferences or unsubscribe from this newsletter.",
            headers={
                "List-ID": "<weekly.example.test>",
                "List-Unsubscribe": "<https://example.test/unsubscribe>",
            },
            p3="phishing", security_context=safe_context,
            spam_evidence={"unsolicited_intent": False, "bulk_distribution": False,
                           "promotional_offer": True, "call_to_action": True},
            raw_prediction="non-spam",
        ), "Primary")
        self.assertEqual(uncertain["authentication"]["spf"], "unknown")

    def test_ml_only_phishing_campaign_without_both_header_and_footer_uses_independent_content_cues(self):
        context = self._ml_only_campaign_context()
        context["combined_classification"] = "Suspicious"
        self.assertEqual(self.route(
            "non-spam", "Weekly newsletter with a seasonal offer",
            "This newsletter features a seasonal collection. Shop now and save 20%.",
            headers={"List-ID": "<weekly.example.test>"},
            p3="phishing", security_context=context,
            spam_evidence={"unsolicited_intent": False, "bulk_distribution": False},
            raw_prediction="non-spam",
        ), 'Primary')

    def test_ml_only_phishing_campaign_without_independent_marketing_content_stays_review(self):
        context = self._ml_only_campaign_context()
        context["combined_classification"] = "Suspicious"
        self.assertEqual(self.route(
            "non-spam", "Routine product status",
            "Your routine account update is ready. Unsubscribe or manage preferences here.",
            headers={"List-ID": "<updates.example.test>",
                     "List-Unsubscribe": "<https://example.test/unsubscribe>"},
            p3="phishing", security_context=context,
            spam_evidence={"unsolicited_intent": False, "bulk_distribution": False},
            raw_prediction="non-spam",
        ), 'Primary')

    def test_ml_only_phishing_with_authentication_warnings_needs_link_or_identity_corroboration(self):
        auth_cases = [
            {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown"},
            {"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "mismatch"},
        ]
        for authentication in auth_cases:
            with self.subTest(authentication=authentication):
                context = self._ml_only_campaign_context()
                context["combined_classification"] = "Suspicious"
                context["authentication"] = authentication
                self.assertEqual(self.route(
                    "non-spam", "Weekly newsletter: 20% off",
                    "This newsletter has a seasonal offer. Shop now and save 20%. "
                    "Manage preferences or unsubscribe.",
                    headers={"List-ID": "<weekly.example.test>",
                             "List-Unsubscribe": "<https://example.test/unsubscribe>"},
                    p3="phishing", security_context=context,
                    spam_evidence={"unsolicited_intent": False, "bulk_distribution": False},
                    raw_prediction="non-spam",
                ), 'Primary')

    def test_ml_only_phishing_requires_explicit_passing_aligned_dmarc_header_from(self):
        context = self._ml_only_campaign_context()
        context["combined_classification"] = "Suspicious"
        headers = {
            "List-ID": "<weekly.example.test>",
            "List-Unsubscribe": "<https://example.test/unsubscribe>",
            "Authentication-Results": (
                "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
                "dmarc=pass"
            ),
        }
        self.assertEqual(self.route(
            "non-spam", "Weekly newsletter: 20% off",
            "This newsletter has a seasonal offer. Shop now and save 20%. "
            "Manage preferences or unsubscribe.",
            headers=headers, p3="phishing", security_context=context,
            spam_evidence={"unsolicited_intent": False, "bulk_distribution": False},
            raw_prediction="non-spam",
        ), 'Primary')

    def test_ml_only_phishing_campaign_with_any_poc3_rule_flag_cannot_route_promotions(self):
        for rule_id in ("POC3_R1", "POC3_R2", "POC3_R3", "POC3_R4", "POC3_R5"):
            with self.subTest(rule_id=rule_id):
                context = self._ml_only_campaign_context()
                context["combined_classification"] = "Suspicious"
                context["poc3_rules"] = [{"id": rule_id, "reason": "synthetic security signal"}]
                self.assertEqual(self.route(
                    "non-spam", "Weekly newsletter: 20% off",
                    "This newsletter has a seasonal offer. Shop now and save 20%. "
                    "Manage preferences or unsubscribe.",
                    headers={"List-ID": "<weekly.example.test>",
                             "List-Unsubscribe": "<https://example.test/unsubscribe>"},
                    p3="phishing", security_context=context,
                    spam_evidence={"unsolicited_intent": False, "bulk_distribution": False},
                    raw_prediction="non-spam",
                ), "Phishing" if rule_id == "POC3_R5" else "Primary")

    def test_ml_only_warning_and_unconfirmed_url_use_primary_fallback(self):
        spoof_context = self._ml_only_campaign_context()
        spoof_context["combined_classification"] = "Suspicious"
        spoof_context["sender_indicators"] = [
            "Message claims a service identity but sender domain is attacker.invalid"
        ]
        self.assertEqual(self.route(
            "non-spam", "Weekly newsletter: 20% off",
            "This newsletter has a seasonal offer. Shop now and save 20%. Unsubscribe.",
            headers={"List-ID": "<weekly.example.test>",
                     "List-Unsubscribe": "<https://example.test/unsubscribe>"},
            p3="phishing", security_context=spoof_context,
            spam_evidence={"unsolicited_intent": False, "bulk_distribution": False},
            raw_prediction="non-spam",
        ), 'Review')

        url_context = self._ml_only_campaign_context()
        url_context["combined_classification"] = "Suspicious"
        url_context["urls"] = [{
            "destination": "http://attacker.invalid/login", "https": False,
            "clickable": True, "indicators": ["URL does not use HTTPS"],
        }]
        url_context["all_destinations_align"] = False
        url_context["security_risk_points"] = 5
        self.assertEqual(self.route(
            "non-spam", "Weekly newsletter: 20% off",
            "This newsletter has a seasonal offer. Shop now and save 20%. Unsubscribe.",
            headers={"List-ID": "<weekly.example.test>",
                     "List-Unsubscribe": "<https://example.test/unsubscribe>"},
            p3="phishing", security_context=url_context,
            spam_evidence={"unsolicited_intent": False, "bulk_distribution": False},
            raw_prediction="non-spam",
        ), "Primary")

    def test_ml_only_p3_and_incomplete_spam_evidence_use_primary_fallback(self):
        for transaction_review, prediction, expected in (
            (True, "non-spam", "Primary"),
            (False, "spam", "Primary"),
        ):
            with self.subTest(transaction_review=transaction_review, prediction=prediction):
                context = self._ml_only_campaign_context()
                context["combined_classification"] = "Suspicious"
                context["transaction_review_applied"] = transaction_review
                self.assertEqual(self.route(
                    prediction, "Weekly newsletter: 20% off",
                    "This newsletter has a seasonal offer. Shop now and save 20%. Unsubscribe.",
                    headers={"List-ID": "<weekly.example.test>",
                             "List-Unsubscribe": "<https://example.test/unsubscribe>"},
                    p3="phishing", security_context=context,
                    spam_evidence={"unsolicited_intent": False, "bulk_distribution": False},
                    raw_prediction="non-spam",
                ), "Primary")

    def test_rule_based_phishing_and_brand_impersonation_cannot_use_promotion_exception(self):
        campaign_headers = {
            "List-ID": "<weekly.example.test>",
            "List-Unsubscribe": "<https://example.test/unsubscribe>",
        }
        body = (
            "This newsletter has a seasonal offer. Shop now and save 20%. "
            "Manage preferences or unsubscribe."
        )
        self.assertEqual(self.route(
            "non-spam", "Security notice: claim your reward",
            "Enter your password to claim the reward. " + body,
            headers=campaign_headers, p3="phishing",
            security_context={
                **self._ml_only_campaign_context(),
                "combined_classification": "Phishing",
                "poc3_rules": [{"id": "POC3_R4", "reason": "synthetic credential lure"}],
            },
            spam_evidence={"unsolicited_intent": False, "bulk_distribution": False},
            raw_prediction="non-spam",
        ), "Phishing")
        self.assertEqual(self.route(
            "non-spam", "Weekly offer from claimed service", body,
            headers=campaign_headers, p3="phishing",
            security_context={
                **self._ml_only_campaign_context(),
                "combined_classification": "Suspicious",
                "sender_indicators": [
                    "Message claims a service identity but sender domain is attacker.invalid"
                ],
            },
            spam_evidence={"unsolicited_intent": False, "bulk_distribution": False},
            raw_prediction="non-spam",
        ), 'Review')

    def test_unconfirmed_url_indicator_does_not_create_review(self):
        self.assertEqual(self.route(
            "review", "Weekly newsletter: 20% off", "Shop now at https://redirect.invalid/claim.",
            headers={"List-Unsubscribe": "<https://example.test/u>"},
            security_context={
                "poc3_rules": [{"id": "POC3_R2", "reason": "synthetic link mismatch"}],
                "combined_classification": "Suspicious", "transaction_review_applied": False,
                "risk_score": 30, "risk_level": "medium", "security_risk_points": 10,
                "authentication": {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown"},
                "sender_indicators": [], "urls": [{"indicators": ["domain_mismatch"]}],
            },
        ), 'Primary')

    def test_credential_lure_disguised_as_marketing_remains_phishing(self):
        self.assertEqual(self.route(
            "non-spam", "Newsletter reward: claim your offer",
            "Enter your password and OTP to redeem the discount.",
            headers={"List-Unsubscribe": "<https://example.test/u>"},
            p3="legitimate", security_context={
                "poc3_rules": [{"id": "POC3_R4", "reason": "synthetic credential request"}],
                "combined_classification": "Phishing", "transaction_review_applied": False,
                "risk_score": 70, "risk_level": "high", "security_risk_points": 30,
                "authentication": {"spf": "fail", "dkim": "fail", "dmarc": "fail", "alignment": "mismatch"},
                "sender_indicators": [], "urls": [],
            },
        ), "Phishing")

    def test_payment_receipt_with_marketing_footer_stays_primary(self):
        self.assertEqual(self.route(
            "non-spam", "Payment received",
            "Your payment completed. Transaction reference TX-445812. Amount INR 750. "
            "You may unsubscribe from our general updates; shop now for a separate offer.",
            headers={"List-Unsubscribe": "<https://example.test/u>"},
            rule_code="TRANSACTIONAL_EVENT",
        ), "Primary")

    def test_shipping_notification_with_discount_language_stays_primary(self):
        self.assertEqual(self.route(
            "non-spam", "Package out for delivery",
            "Your package is out for delivery. Tracking ID: TRACK-88291. "
            "The footer mentions 10% off and shop now for a future purchase.",
            headers={"Precedence": "bulk", "List-Unsubscribe": "<https://example.test/u>"},
            rule_code="TRANSACTIONAL_EVENT",
        ), "Primary")

    def test_ordinary_newsletter_routes_promotions_not_spam(self):
        self.assertEqual(self.route(
            "non-spam", "Weekly reading newsletter",
            "This week's digest contains curated stories. You are receiving this email because you joined the reading list.",
            headers={"List-ID": "<reading.example.test>"},
            spam_evidence={"unsolicited_intent": False, "promotional_offer": False,
                           "call_to_action": False, "bulk_distribution": True},
        ), "Primary")

    def test_explicit_non_subscription_evidence_supports_contextual_spam(self):
        complete = {"unsolicited_intent": True, "promotional_offer": True,
                    "call_to_action": True, "bulk_distribution": True}
        incomplete = {**complete, "unsolicited_intent": False}
        self.assertEqual(self.route(
            "spam", "Unsolicited flash sale", "Never subscribed. Shop now for a 70% discount.",
            p3="legitimate", spam_evidence=complete,
        ), "Spam")
        self.assertEqual(self.route(
            "spam", "Unsolicited flash sale", "Never subscribed. Shop now for a 70% discount.",
            p3="legitimate", spam_evidence=incomplete,
        ), 'Spam')

    def test_unsolicited_bulk_evidence_with_poc2_review_stays_review(self):
        self.assertEqual(self.route(
            "review", "Weekly sale: 70% off",
            "You did not subscribe. Shop now and claim the offer.",
            headers={"List-ID": "<campaign.example.test>", "Precedence": "bulk"},
            p3="phishing",
            spam_evidence={"unsolicited_intent": True, "promotional_offer": True,
                           "call_to_action": True, "bulk_distribution": True},
            security_context={
                "poc3_rules": [], "combined_classification": "Suspicious",
                "transaction_review_applied": False, "risk_score": 20, "risk_level": "low",
                "security_risk_points": 0,
                "authentication": {"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"},
                "sender_domain": "example.test",
                "sender_indicators": [], "sender_domain_syntax": "valid",
                "strict_authentication_alignment": True, "all_destinations_align": "no_clickable_links",
                "urls": [],
            },
        ), 'Spam')

    def test_poc3_r2_alone_is_not_a_review_reason(self):
        self.assertEqual(self.route(
            "non-spam", "UPI payment receipt", "Your payment was received.",
            rule_code="TRANSACTIONAL_EVENT",
            security_context={
                "poc3_rules": [{"id": "POC3_R2", "reason": "synthetic possible tracking mismatch"}],
                "combined_classification": "Suspicious", "transaction_review_applied": False,
                "risk_score": 15, "risk_level": "low", "security_risk_points": 10,
                "authentication": {"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"},
                "sender_indicators": [], "urls": [],
            },
        ), 'Primary')

    def test_poc2_spam_routes_spam_without_higher_priority_threat(self):
        self.assertEqual(self.route(
            "spam", "Unwanted campaign", "Repeated solicitation.",
            spam_evidence={"unsolicited_intent": True, "promotional_offer": True,
                           "call_to_action": True, "bulk_distribution": True},
        ), "Spam")

    def test_bulk_headers_without_promotional_content_do_not_route_to_promotions(self):
        self.assertEqual(self.route(
            "non-spam", "Monthly account status", "Your account activity report is ready.",
            headers={"List-Unsubscribe": "<https://example.test/u>"},
        ), "Primary")

    def test_model_only_phishing_prediction_is_uncertain_review(self):
        self.assertEqual(self.route(
            "non-spam", "Payment update", "A synthetic transaction notice.", p3="phishing",
            security_context={
                "poc3_rules": [], "combined_classification": "Suspicious",
                "transaction_review_applied": False, "risk_score": 0, "risk_level": "low",
                "security_risk_points": 0,
                "authentication": {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown"},
                "sender_indicators": [], "urls": [],
            },
        ), 'Primary')

    def test_p3_ml_only_with_unknown_authentication_cannot_pass_stage_one(self):
        context = self._ml_only_campaign_context()
        context["authentication"] = {
            "spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown",
        }
        self.assertEqual(self.route(
            "non-spam", "Routine update", "Please review the attached update.",
            p3="phishing", security_context=context,
        ), 'Primary')

    def test_p3_ml_only_with_passing_auth_but_missing_dmarc_header_from_stays_review(self):
        context = self._ml_only_campaign_context()
        context["authentication"] = {
            "spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned",
        }
        # A supplied alignment summary does not replace explicit DMARC
        # header.from evidence in Authentication-Results.
        self.assertEqual(self.route(
            "non-spam", "Routine update", "Please review the attached update.",
            headers={"Authentication-Results": (
                "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; dmarc=pass"
            )}, p3="phishing", security_context=context,
        ), 'Primary')

    def test_p3_ml_only_with_explicit_aligned_dmarc_and_no_purpose_stays_review(self):
        context = self._ml_only_campaign_context()
        self.assertEqual(self.route(
            "non-spam", "Routine update", "Please review the attached update.",
            p3="phishing", security_context=context,
        ), 'Primary')
        self.assertEqual(context.get("routing_reason_code"), "CLASSIFY_PRIMARY_DEFAULT")

    def test_model_only_phishing_with_independently_verified_transaction_routes_primary(self):
        context = {
            "poc3_rules": [], "combined_classification": "Suspicious",
            "transaction_review_applied": False, "risk_score": 20, "risk_level": "low",
            "security_risk_points": 0,
            "authentication": {"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"},
            "sender_domain": "example.test",
            "sender_indicators": [], "sender_domain_syntax": "valid",
            "strict_authentication_alignment": True, "all_destinations_align": True,
            "urls": [],
        }
        self.assertEqual(self.route(
            "non-spam", "Account debit alert", "Your account was debited. Reference TX-730812. Amount INR 900.",
            p3="phishing", rule_code="TRANSACTIONAL_EVENT", security_context=context,
        ), "Primary")

    def test_p3_ml_only_with_poc2_review_and_corroborated_purpose_routes_primary(self):
        context = self._ml_only_campaign_context()
        self.assertEqual(self.route(
            "review", "Account debit alert",
            "Your account was debited. Reference TX-730812. Amount INR 900.",
            p3="phishing", security_context=context,
            spam_evidence={
                "unsolicited_intent": False, "promotional_offer": False,
                "call_to_action": False, "bulk_distribution": False,
            },
            raw_prediction="non-spam",
        ), "Primary")
        self.assertEqual(
            context.get("routing_reason_code"),
            'CLASSIFY_PRIMARY_FINANCIAL_CONTEXT',
        )

    def test_ml_only_primary_clearance_does_not_ignore_independent_url_warning(self):
        context = self._ml_only_campaign_context()
        context["urls"] = [{
            "destination": "http://untrusted.example.invalid/transaction",
            "https": False,
            "clickable": True,
            "indicators": ["URL does not use HTTPS"],
        }]
        context["all_destinations_align"] = False
        context["security_risk_points"] = 5
        context["risk_score"] = 25
        self.assertEqual(self.route(
            "review", "Account debit alert",
            "Your account was debited. Reference TX-730812. Amount INR 900.",
            p3="phishing", security_context=context,
            spam_evidence={"unsolicited_intent": False, "bulk_distribution": False},
            raw_prediction="non-spam",
        ), 'Primary')

    def test_poc3_phishing_alone_does_not_use_weak_signal_reason(self):
        context = self._strict_review_context()
        self.assertEqual(self.route(
            "non-spam", "General notice", "Please review this general notice.",
            p3="phishing", security_context=context,
        ), 'Primary')
        self.assertNotEqual(
            context.get("routing_reason_code"),
            "ROUTE_POC3_PHISHING_WITH_WEAK_SIGNALS",
        )

    def test_poc3_ml_only_prediction_plus_weak_destination_uses_primary_default(self):
        context = self._strict_review_context(p3_rules=[{"id": "POC3_R2"}])
        self.assertEqual(self.route(
            "non-spam", "General notice", "Please review this general notice.",
            p3="phishing", security_context=context,
        ), 'Primary')
        self.assertEqual(
            context.get("routing_reason_code"),
            "CLASSIFY_PRIMARY_DEFAULT",
        )

    def test_poc3_ml_only_prediction_plus_weak_sender_uses_primary_default(self):
        context = self._strict_review_context(p3_rules=[{"id": "POC3_R3"}])
        self.assertEqual(self.route(
            "non-spam", "General notice", "Please review this general notice.",
            p3="phishing", security_context=context,
        ), 'Primary')
        self.assertEqual(
            context.get("routing_reason_code"),
            "CLASSIFY_PRIMARY_DEFAULT",
        )

    def test_poc3_ml_only_prediction_plus_poc2_review_uses_primary_default(self):
        context = self._strict_review_context()
        self.assertEqual(self.route(
            "review", "General notice", "Please review this general notice.",
            p3="phishing", security_context=context,
            spam_evidence={"unsolicited_intent": False, "bulk_distribution": False},
            raw_prediction="non-spam",
        ), 'Primary')
        self.assertEqual(
            context.get("routing_reason_code"),
            "CLASSIFY_PRIMARY_DEFAULT",
        )

    def test_correlated_action_link_and_public_sender_warnings_route_review(self):
        context = self._strict_review_context(p3_rules=[
            {"id": "POC3_R2"}, {"id": "POC3_R3"},
        ], urls=[{
            "destination": "https://outside.example/verify", "domain": "outside.example",
            "clickable": True, "display_text": "verify your account", "indicators": [],
        }], authentication={
            "spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown",
        })
        context.update({"sender_domain": "gmail.com", "sender_address": "Person <person@gmail.com>"})
        self.assertEqual(self.route(
            "non-spam", "University account verification",
            "Please verify your account using https://outside.example/verify.",
            p3="phishing", security_context=context,
        ), "Review")
        self.assertEqual(
            context.get("routing_reason_code"),
            "ROUTE_CORROBORATED_WEAK_POC3_SECURITY_EVIDENCE",
        )

    def test_one_weak_signal_or_model_only_does_not_create_review(self):
        cases = (
            (self._strict_review_context(p3_rules=[{"id": "POC3_R2"}]), "legitimate"),
            (self._strict_review_context(p3_rules=[{"id": "POC3_R3"}]), "legitimate"),
            (self._strict_review_context(), "phishing"),
        )
        for context, p3 in cases:
            with self.subTest(context=context, p3=p3):
                self.assertEqual(self.route(
                    "non-spam", "General notice", "A routine notice.",
                    p3=p3, security_context=context,
                ), "Primary")

    def test_authentication_mismatch_plus_model_warning_alone_does_not_create_review(self):
        context = self._strict_review_context(authentication={
            "spf": "pass", "dkim": "pass", "dmarc": "unknown", "alignment": "mismatch",
        })
        self.assertEqual(self.route(
            "non-spam", "Email address confirmation", "Confirm your email address to finish setup.",
            p3="phishing", security_context=context,
        ), "Primary")

    def test_raw_poc2_spam_without_contextual_spam_evidence_does_not_corroborate_poc3(self):
        self.assertEqual(self.route(
            "non-spam", "Verify your email address", "Confirm your address to finish signup.",
            p3="phishing", raw_prediction="spam",
            spam_evidence={"unsolicited_intent": False, "promotional_offer": False,
                           "call_to_action": False, "bulk_distribution": False},
        ), "Primary")

    def test_corroborated_weak_evidence_routes_review_before_safe_purpose(self):
        context = self._strict_review_context(
            p3_rules=[{"id": "POC3_R2"}],
            urls=[{
                "destination": "https://outside.example/transaction", "domain": "outside.example",
                "clickable": True, "display_text": "review your transaction", "indicators": [],
            }],
            authentication={
                "spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown",
            },
        )
        self.assertEqual(self.route(
            "non-spam", "Bank transaction completed",
            "Please review your account transaction at https://outside.example/transaction.",
            p3="phishing", security_context=context,
        ), "Review")
        self.assertEqual(
            context.get("routing_reason_code"),
            "ROUTE_CORROBORATED_WEAK_POC3_SECURITY_EVIDENCE",
        )

    def test_confirmed_phishing_precedes_weak_authentication_warning(self):
        confirmed_context = self._strict_review_context(p3_rules=[{"id": "POC3_R5"}])
        self.assertEqual(self.route(
            "non-spam", "General notice", "Please review this general notice.",
            p3="phishing", security_context=confirmed_context,
        ), "Phishing")
        self.assertEqual(confirmed_context.get("routing_reason_code"), "ROUTE_CONFIRMED_PHISHING")

        auth_context = self._strict_review_context(p3_rules=[{"id": "POC3_R2"}])
        auth_context["authentication"] = {
            "spf": "fail", "dkim": "pass", "dmarc": "pass", "alignment": "aligned",
        }
        self.assertEqual(self.route(
            "non-spam", "General notice", "Please review this general notice.",
            p3="phishing", security_context=auth_context,
        ), "Primary")
        self.assertEqual(
            auth_context.get("routing_reason_code"),
            "CLASSIFY_PRIMARY_DEFAULT",
        )

    def test_poc2_review_with_low_information_content_remains_review(self):
        self.assertEqual(self.route(
            "review", "Routine note", "Please see the attached update.",
            p3="legitimate",
        ), 'Primary')

    def test_safe_default_requires_known_passing_authentication(self):
        cases = (
            ({"spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown"}, "Primary"),
            ({"spf": "fail", "dkim": "pass", "dmarc": "pass", "alignment": "mismatch"}, "Primary"),
        )
        for auth, expected in cases:
            with self.subTest(authentication=auth):
                context = self._strict_review_context(authentication=auth)
                context["combined_classification"] = "Legitimate"
                self.assertEqual(self.route(
                    "non-spam", "A note about next week", "Thanks for your message. Talk soon.",
                    security_context=context,
                ), expected)

    def test_authentication_pass_without_independent_purpose_does_not_clear_phishing_alarm(self):
        context = {
            "poc3_rules": [], "combined_classification": "Suspicious",
            "transaction_review_applied": False, "risk_score": 20, "risk_level": "low",
            "security_risk_points": 0,
            "authentication": {"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"},
            "sender_domain": "example.test",
            "sender_indicators": [], "sender_domain_syntax": "valid",
            "strict_authentication_alignment": True, "all_destinations_align": True,
            "urls": [],
        }
        self.assertEqual(self.route(
            "non-spam", "A routine note", "Please review the attached update.",
            p3="phishing", security_context=context,
        ), 'Primary')

    def test_third_party_payment_provider_link_is_not_malicious_by_domain_alone(self):
        context = {
            "poc3_rules": [], "combined_classification": "Suspicious",
            "transaction_review_applied": False, "risk_score": 20, "risk_level": "low",
            "security_risk_points": 0,
            "authentication": {"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"},
            "sender_indicators": [], "sender_domain_syntax": "valid",
            "strict_authentication_alignment": True, "all_destinations_align": False,
            "urls": [{"domain": "processor.example", "clickable": True, "indicators": []}],
        }
        self.assertEqual(self.route(
            "non-spam", "Transfer settlement completed",
            "Reference TX-993817. Amount INR 1,450. Receipt on the payment processor portal.",
            p3="phishing", rule_code="TRANSACTIONAL_EVENT", security_context=context,
        ), 'Primary')

    def test_financial_action_to_external_url_without_receipt_context_remains_review(self):
        self.assertEqual(self.route(
            "non-spam", "Bank account review", "Review the account update at https://processor.example/check.",
            p3="legitimate", security_context={
                "poc3_rules": [{"id": "POC3_R2", "reason": "synthetic possible third-party link mismatch"}],
                "combined_classification": "Suspicious", "transaction_review_applied": False,
                "risk_score": 10, "risk_level": "low", "security_risk_points": 10,
                "authentication": {"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"},
                "sender_indicators": [], "urls": [{"domain": "processor.example", "clickable": True, "indicators": []}],
            },
        ), 'Primary')

    def test_poc2_complete_spam_evidence_routes_spam_despite_model_only_p3_alarm(self):
        self.assertEqual(self.route(
            "spam", "Unsolicited offer", "Shop now for a discount.", p3="phishing",
            security_context={
                "poc3_rules": [], "combined_classification": "Suspicious",
                "transaction_review_applied": False, "risk_score": 30, "risk_level": "medium",
                "security_risk_points": 0,
                "authentication": {"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"},
                "sender_domain": "example.test",
                "sender_indicators": [], "urls": [],
            },
            spam_evidence={"unsolicited_intent": True, "promotional_offer": True,
                           "call_to_action": True, "bulk_distribution": True},
        ), "Spam")

    def test_incomplete_spam_evidence_uses_primary_fallback_not_review(self):
        self.assertEqual(self.route(
            "spam", "Unrequested note", "A limited update.",
            spam_evidence={"unsolicited_intent": True, "promotional_offer": True,
                           "call_to_action": False, "bulk_distribution": True},
        ), 'Primary')

    def test_corroborated_bookings_are_not_held_for_missing_authentication_alone(self):
        context = {
            "poc3_rules": [], "combined_classification": "Legitimate",
            "transaction_review_applied": False, "risk_score": 0, "risk_level": "low",
            "security_risk_points": 0,
            "authentication": {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown"},
            "sender_indicators": [], "sender_domain_syntax": "valid",
            "strict_authentication_alignment": False, "all_destinations_align": "no_clickable_links",
            "urls": [],
        }
        examples = (
            ("Flight booking confirmation", "Your reservation is confirmed. PNR AB12CD. Departure 12 Dec 2026."),
            ("Train ticket issued", "Your train ticket is issued. PNR ZX78PQ, seat number 42, departure 14 Dec 2026."),
            ("Hotel reservation confirmed", "Your hotel booking is confirmed. Booking reference HTL-8821. Check-in 18 Dec 2026."),
        )
        for subject, body in examples:
            with self.subTest(subject=subject):
                self.assertEqual(self.route(
                    "non-spam", subject, body, rule_code="TRANSACTIONAL_EVENT",
                    security_context=context,
                ), "Primary")

    def test_corroborated_utility_invoice_and_academic_notice_route_primary(self):
        context = {
            "poc3_rules": [], "combined_classification": "Legitimate",
            "transaction_review_applied": False, "risk_score": 0, "risk_level": "low",
            "security_risk_points": 0,
            "authentication": {"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"},
            "sender_indicators": [], "sender_domain_syntax": "valid",
            "strict_authentication_alignment": False, "all_destinations_align": "no_clickable_links",
            "urls": [],
        }
        examples = (
            ("Electricity bill available", "Your utility bill was generated. Consumer number 883241. Amount due INR 1,240; due date 30 Nov 2026."),
            ("Exam schedule published", "Your examination is scheduled on 12 Dec 2026 at 9:30 am, Hall B. Roll number 238441."),
            ("Interview invitation", "You are invited to an interview for the analyst role on 2 Dec 2026 at 10:00 am. Join meeting using your calendar invite."),
        )
        for subject, body in examples:
            with self.subTest(subject=subject):
                self.assertEqual(self.route(
                    "non-spam", subject, body, security_context=context,
                ), "Primary")

    def test_corroborated_personal_work_and_account_lifecycle_route_primary(self):
        context = {
            "poc3_rules": [], "combined_classification": "Legitimate",
            "transaction_review_applied": False, "risk_score": 0, "risk_level": "low",
            "security_risk_points": 0,
            "authentication": {"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"},
            "sender_indicators": [], "sender_domain_syntax": "valid",
            "strict_authentication_alignment": False, "all_destinations_align": "no_clickable_links",
            "urls": [],
        }
        cases = (
            ("Follow-up from our meeting", "Following up on our meeting. Please review the draft on 3 Dec 2026."),
            ("Password reset completed", "Your password reset was completed today at 10:30. Reference ID RST-88219."),
        )
        for subject, body in cases:
            with self.subTest(subject=subject):
                expected = "Primary"
                self.assertEqual(self.route(
                    "non-spam", subject, body, security_context=context,
                ), expected)

    def test_review_band_alone_does_not_block_corroborated_safe_purpose(self):
        context = {
            "poc3_rules": [], "combined_classification": "Legitimate",
            "transaction_review_applied": False, "risk_score": 0, "risk_level": "low",
            "security_risk_points": 0,
            "authentication": {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown"},
            "sender_indicators": [], "sender_domain_syntax": "valid",
            "strict_authentication_alignment": False, "all_destinations_align": "no_clickable_links",
            "urls": [],
        }
        self.assertEqual(self.route(
            "review", "Flight booking confirmation",
            "Your reservation is confirmed. PNR AB12CD. Departure 12 Dec 2026.",
            security_context=context, raw_prediction="non-spam", decision_score=0.12,
        ), "Primary")

    def test_transaction_review_ml_only_phishing_with_strict_safe_receipt_clears_to_primary(self):
        self.assertEqual(self.route(
            "review", "UPI payment successful",
            "Your UPI payment was successful. Reference TX-88321. Amount INR 750.",
            p3="phishing", rule_code="TRANSACTIONAL_EVENT",
            security_context=self._strict_review_context(transaction_review=True),
            raw_prediction="non-spam", decision_score=0.08,
        ), "Primary")

    def test_transaction_purpose_does_not_reintroduce_authentication_review(self):
        body = "Your UPI payment was successful. Reference TX-88321. Amount INR 750."
        missing_dmarc = self._strict_review_context(transaction_review=True)
        self.assertEqual(self.route(
            "review", "UPI payment successful", body, p3="phishing",
            rule_code="TRANSACTIONAL_EVENT", headers={}, security_context=missing_dmarc,
            raw_prediction="non-spam", decision_score=0.08,
        ), 'Primary')
        failed_dmarc = self._strict_review_context(
            transaction_review=True,
            authentication={"spf": "pass", "dkim": "pass", "dmarc": "fail", "alignment": "mismatch"},
        )
        self.assertEqual(self.route(
            "review", "UPI payment successful", body, p3="phishing",
            rule_code="TRANSACTIONAL_EVENT", security_context=failed_dmarc,
            raw_prediction="non-spam", decision_score=0.08,
        ), "Primary")

    def test_transaction_purpose_does_not_reintroduce_weak_poc3_or_url_review(self):
        body = "Your UPI payment was successful. Reference TX-88321. Amount INR 750."
        context = self._strict_review_context(
            transaction_review=True, p3_rules=[{"id": "POC3_R2", "reason": "mismatch"}],
        )
        self.assertEqual(self.route(
            "review", "UPI payment successful", body, p3="phishing",
            rule_code="TRANSACTIONAL_EVENT", security_context=context,
            raw_prediction="non-spam", decision_score=0.08,
        ), 'Primary')

    def test_transaction_review_clearance_requires_authentication_header_from_alignment(self):
        body = "Your UPI payment was successful. Reference TX-88321. Amount INR 750."
        context = self._strict_review_context(transaction_review=True)
        self.assertEqual(self.route(
            "non-spam", "UPI payment successful", body, p3="phishing",
            rule_code="TRANSACTIONAL_EVENT", security_context=context,
            headers={"Authentication-Results": (
                "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
                "dmarc=pass"
            )},
        ), 'Primary')

    def test_transaction_review_clearance_rejects_unknown_auth_and_unsolicited_evidence(self):
        body = "Your UPI payment was successful. Reference TX-88321. Amount INR 750."
        unknown_auth = self._strict_review_context(transaction_review=True, authentication={
            "spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown",
        })
        self.assertEqual(self.route(
            "non-spam", "UPI payment successful", body, p3="phishing",
            rule_code="TRANSACTIONAL_EVENT", security_context=unknown_auth,
        ), 'Primary')
        self.assertEqual(self.route(
            "non-spam", "UPI payment successful", body, p3="phishing",
            rule_code="TRANSACTIONAL_EVENT",
            spam_evidence={"unsolicited_intent": True},
            security_context=self._strict_review_context(transaction_review=True),
        ), "Primary")
        high_risk_url = [{
            "destination": "http://short.test/login", "https": False,
            "indicators": ["URL does not use HTTPS"],
        }]
        context = self._strict_review_context(transaction_review=True, urls=high_risk_url, security_risk_points=5)
        self.assertEqual(self.route(
            "review", "UPI payment successful", body, p3="phishing",
            rule_code="TRANSACTIONAL_EVENT", security_context=context,
            raw_prediction="non-spam", decision_score=0.08,
        ), "Primary")

    def test_approved_transaction_clearance_is_not_overridden_by_ordinary_verification_gate(self):
        context = self._strict_review_context(transaction_review=True)
        result = self.route(
            "review", "UPI transaction verification",
            "Your UPI transfer completed. Transaction reference TX-88321. Amount INR 750. "
            "Your verification code is 219640 to confirm this completed payment.",
            p3="phishing", rule_code="TRANSACTIONAL_EVENT",
            security_context=context, raw_prediction="non-spam", decision_score=0.08,
        )
        self.assertEqual(result, "Primary")
        self.assertEqual(context.get("routing_reason_code"), 'CLASSIFY_PRIMARY_ORDINARY_OTP')

    def test_strictly_authenticated_personal_review_band_routes_primary(self):
        self.assertEqual(self.route(
            "review", "Follow-up from our meeting",
            "Following up on our meeting. Please review the project draft on 3 Dec 2026.",
            security_context=self._strict_review_context(),
            raw_prediction="non-spam", decision_score=0.08,
        ), "Primary")

    def test_strictly_authenticated_campaign_review_routes_promotions(self):
        self.assertEqual(self.route(
            "review", "Weekly newsletter with a 20% discount",
            "In this issue: save 20% on the seasonal collection. Shop now to claim the deal.",
            headers={
                "Authentication-Results": (
                    "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
                    "dmarc=pass header.from=example.test"
                ),
                "Feedback-ID": "synthetic-campaign-1",
            },
            security_context=self._strict_review_context(),
            raw_prediction="non-spam", decision_score=0.08,
        ), "Primary")

    def test_campaign_header_footer_without_actual_promo_content_keeps_poc2_review(self):
        headers = {
            "Authentication-Results": (
                "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
                "dmarc=pass header.from=example.test"
            ),
            "List-ID": "<weekly-updates.example.test>",
            "List-Unsubscribe": "<https://example.test/unsubscribe>",
        }
        context = self._strict_review_context()
        context["combined_classification"] = "Suspicious"
        p2_result = {
            "prediction": "review",
            "final_prediction": "review",
            "raw_prediction": "non-spam",
            "decision_score": -0.12,
            "spam_evidence": {
                "unsolicited_intent": False,
                "promotional_offer": False,
                "call_to_action": False,
                "bulk_distribution": True,
            },
        }
        original_p2_result = deepcopy(p2_result)

        tab = security_analysis.assign_inbox_tab(
            poc2_result=p2_result,
            poc3_result={"prediction": "legitimate", "decision_score": -0.42},
            subject="Weekly account update",
            body="You are receiving this email because you joined the updates list. Unsubscribe or manage preferences.",
            headers=headers,
            security_context=context,
        )

        self.assertEqual(tab, 'Primary')
        self.assertEqual(p2_result, original_p2_result)
        self.assertEqual(p2_result["final_prediction"], "review")
        self.assertEqual(p2_result["decision_score"], -0.12)
        self.assertIs(p2_result["spam_evidence"]["unsolicited_intent"], False)
        self.assertIs(p2_result["spam_evidence"]["bulk_distribution"], True)

    def test_campaign_review_exception_fails_closed_on_authentication_gaps_or_conflicts(self):
        campaign_headers = {
            "List-ID": "<weekly-updates.example.test>",
            "List-Unsubscribe": "<https://example.test/unsubscribe>",
        }
        cases = (
            (
                "all unknown",
                {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown"},
                None,
            ),
            (
                "SPF fail",
                {"spf": "fail", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"},
                "mx; spf=fail; dkim=pass header.d=example.test; dmarc=pass header.from=example.test",
            ),
            (
                "DKIM unknown",
                {"spf": "pass", "dkim": "unknown", "dmarc": "pass", "alignment": "aligned"},
                "mx; spf=pass; dmarc=pass header.from=example.test",
            ),
            (
                "DMARC fail",
                {"spf": "pass", "dkim": "pass", "dmarc": "fail", "alignment": "mismatch"},
                "mx; spf=pass; dkim=pass header.d=example.test; dmarc=fail header.from=other.test",
            ),
            (
                "alignment mismatch",
                {"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "mismatch"},
                "mx; spf=pass; dkim=pass header.d=example.test; dmarc=pass header.from=other.test",
            ),
            (
                "no explicit header.from",
                {"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"},
                "mx; spf=pass; dkim=pass header.d=example.test; dmarc=pass",
            ),
        )
        for label, authentication, auth_header in cases:
            with self.subTest(case=label):
                context = self._strict_review_context(authentication=authentication)
                context["combined_classification"] = "Suspicious"
                headers = dict(campaign_headers)
                if auth_header is not None:
                    headers["Authentication-Results"] = auth_header
                self.assertEqual(self.route(
                    "review", "Weekly update",
                    "You are receiving this email because you joined the updates list. Unsubscribe.",
                    headers=headers, security_context=context,
                    spam_evidence={"unsolicited_intent": False, "bulk_distribution": True},
                    raw_prediction="non-spam", decision_score=-0.12,
                ), 'Primary')

    def test_campaign_review_exception_rejects_spam_url_and_destination_warnings(self):
        campaign_headers = {
            "Authentication-Results": (
                "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
                "dmarc=pass header.from=example.test"
            ),
            "List-ID": "<weekly-updates.example.test>",
            "List-Unsubscribe": "<https://example.test/unsubscribe>",
        }
        complete_spam = {
            "unsolicited_intent": True,
            "promotional_offer": True,
            "call_to_action": True,
            "bulk_distribution": True,
        }
        self.assertEqual(self.route(
            "spam", "Unsolicited campaign",
            "You did not subscribe. Claim a 50% offer and shop now.",
            headers=campaign_headers, spam_evidence=complete_spam,
            security_context=self._strict_review_context(),
        ), "Spam")

        self.assertEqual(self.route(
            "review", "Weekly account update",
            "You are receiving this email because you joined the updates list. Unsubscribe.",
            headers=campaign_headers,
            spam_evidence={"unsolicited_intent": True, "bulk_distribution": True},
            security_context=self._strict_review_context(),
            raw_prediction="non-spam", decision_score=-0.12,
        ), 'Primary')

        for indicator in (
            "URL does not use HTTPS",
            "URL has an unusually long query string",
        ):
            with self.subTest(url_indicator=indicator):
                context = self._strict_review_context(
                    urls=[{
                        "destination": "https://links.example.test/click?campaign=synthetic",
                        "https": True,
                        "clickable": True,
                        "indicators": [indicator],
                    }],
                    security_risk_points=8 if "long query" in indicator else 5,
                )
                context["combined_classification"] = "Suspicious"
                self.assertEqual(self.route(
                    "review", "Weekly update",
                    "You are receiving this email because you joined the updates list. Unsubscribe.",
                    headers=campaign_headers, security_context=context,
                    spam_evidence={"unsolicited_intent": False, "bulk_distribution": True},
                    raw_prediction="non-spam", decision_score=-0.12,
                ), "Primary")

        destination_warning = self._strict_review_context(urls=[{
            "destination": "https://external.example.test/click",
            "https": True,
            "clickable": True,
            "indicators": [],
        }])
        destination_warning["all_destinations_align"] = False
        destination_warning["combined_classification"] = "Suspicious"
        self.assertEqual(self.route(
            "review", "Weekly update",
            "You are receiving this email because you joined the updates list. Unsubscribe.",
            headers=campaign_headers, security_context=destination_warning,
            spam_evidence={"unsolicited_intent": False, "bulk_distribution": True},
            raw_prediction="non-spam", decision_score=-0.12,
        ), "Primary")

    def test_campaign_review_exception_preserves_poc3_sender_transaction_and_content_guards(self):
        headers = {
            "Authentication-Results": (
                "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
                "dmarc=pass header.from=example.test"
            ),
            "List-ID": "<weekly-updates.example.test>",
            "List-Unsubscribe": "<https://example.test/unsubscribe>",
        }
        spam_evidence = {"unsolicited_intent": False, "bulk_distribution": True}

        for rule_id in ("POC3_R2", "POC3_R3"):
            with self.subTest(rule_id=rule_id):
                context = self._strict_review_context(p3_rules=[{"id": rule_id, "reason": "synthetic warning"}])
                context["combined_classification"] = "Suspicious"
                self.assertEqual(self.route(
                    "review", "Weekly update",
                    "You are receiving this email because you joined the updates list. Unsubscribe.",
                    headers=headers, security_context=context, spam_evidence=spam_evidence,
                    raw_prediction="non-spam", decision_score=-0.12,
                ), 'Primary')

        for context, p3, subject, body, expected in (
            (
                self._strict_review_context(p3_rules=[{"id": "POC3_R4", "reason": "credential lure"}]),
                "legitimate", "Weekly update", "You are receiving this email because you joined. Unsubscribe.", "Primary",
            ),
            (
                dict(self._strict_review_context(), sender_indicators=["Reply-To domain differs from From"]),
                "legitimate", "Weekly update", "You are receiving this email because you joined. Unsubscribe.", "Primary",
            ),
            (
                self._strict_review_context(transaction_review=True),
                "legitimate", "Weekly update", "You are receiving this email because you joined. Unsubscribe.", "Primary",
            ),
            (
                self._strict_review_context(),
                "phishing", "Weekly update", "You are receiving this email because you joined. Unsubscribe.", "Primary",
            ),
            (
                self._strict_review_context(),
                "legitimate", "Weekly update", "Please send your OTP to keep receiving updates.", "Phishing",
            ),
        ):
            context["combined_classification"] = "Suspicious" if p3 == "phishing" else "Review"
            with self.subTest(p3=p3, expected=expected, context=context):
                self.assertEqual(self.route(
                    "review", subject, body, headers=headers, p3=p3,
                    security_context=context, spam_evidence=spam_evidence,
                    raw_prediction="non-spam", decision_score=-0.12,
                ), expected)

    def test_campaign_review_exception_requires_both_campaign_header_and_footer(self):
        auth = {
            "Authentication-Results": (
                "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
                "dmarc=pass header.from=example.test"
            ),
        }
        cases = (
            (auth, "You are receiving this email because you joined the updates list. Unsubscribe."),
            ({**auth, "List-ID": "<weekly.example.test>"}, "A routine update is available to view."),
        )
        for headers, body in cases:
            with self.subTest(headers=tuple(sorted(headers)), body_has_footer="Unsubscribe" in body):
                self.assertEqual(self.route(
                    "review", "Weekly update", body, headers=headers,
                    security_context=self._strict_review_context(),
                    spam_evidence={"unsolicited_intent": False, "bulk_distribution": True},
                    raw_prediction="non-spam", decision_score=-0.12,
                ), 'Primary')

    def test_campaign_review_exception_requires_explicit_security_context_fields(self):
        headers = {
            "Authentication-Results": (
                "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
                "dmarc=pass header.from=example.test"
            ),
            "List-ID": "<weekly.example.test>",
            "List-Unsubscribe": "<https://example.test/unsubscribe>",
        }
        for missing_field in (
            "poc3_rules",
            "sender_indicators",
            "urls",
            "all_destinations_align",
            "transaction_review_applied",
        ):
            with self.subTest(missing_field=missing_field):
                context = dict(self._strict_review_context())
                context.pop(missing_field)
                self.assertEqual(self.route(
                    "review", "Weekly update",
                    "You are receiving this email because you joined the updates list. Unsubscribe.",
                    headers=headers, security_context=context,
                    spam_evidence={"unsolicited_intent": False, "bulk_distribution": True},
                    raw_prediction="non-spam", decision_score=-0.12,
                ), 'Primary')

    def test_strict_authentication_alone_does_not_clear_unclear_or_credential_content(self):
        context = self._strict_review_context()
        self.assertEqual(self.route(
            "review", "A notice", "Please review the update.",
            security_context=context, raw_prediction="non-spam", decision_score=0.08,
        ), 'Primary')
        self.assertEqual(self.route(
            "review", "Account update", "Send your password to confirm your account.",
            security_context=context, raw_prediction="non-spam", decision_score=0.08,
        ), "Phishing")

    def test_campaign_with_p2_bulk_or_unsolicited_evidence_does_not_use_review_exception(self):
        for key in ("bulk_distribution", "unsolicited_intent"):
            with self.subTest(key=key):
                self.assertEqual(self.route(
                    "review", "Weekly newsletter with a 20% discount",
                    "In this issue: save 20% on the seasonal collection. Shop now to claim the deal.",
                    headers={"Feedback-ID": "synthetic-campaign-1"},
                    spam_evidence={key: True},
                    security_context=self._strict_review_context(),
                    raw_prediction="non-spam", decision_score=0.08,
                ), 'Primary')

    def test_primary_purpose_uses_policy_despite_nonconfirmed_warnings(self):
        body = "Your reservation is confirmed. PNR AB12CD. Departure 12 Dec 2026."
        failed_auth = {
            "poc3_rules": [], "combined_classification": "Suspicious",
            "transaction_review_applied": False, "risk_score": 10, "risk_level": "low",
            "security_risk_points": 0,
            "authentication": {"spf": "fail", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown"},
            "sender_indicators": [], "sender_domain_syntax": "valid",
            "strict_authentication_alignment": False, "all_destinations_align": "no_clickable_links",
            "urls": [],
        }
        self.assertEqual(self.route(
            "non-spam", "Flight booking confirmation", body,
            security_context=failed_auth,
        ), 'Primary')
        failed_auth["authentication"] = {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown"}
        failed_auth["transaction_review_applied"] = True
        self.assertEqual(self.route(
            "non-spam", "Flight booking confirmation", body,
            security_context=failed_auth,
        ), "Primary")

    def test_unknown_authentication_does_not_resolve_poc3_ml_only_phishing(self):
        context = {
            "poc3_rules": [], "combined_classification": "Suspicious",
            "transaction_review_applied": False, "risk_score": 20, "risk_level": "low",
            "security_risk_points": 0,
            "authentication": {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown"},
            "sender_indicators": [], "sender_domain_syntax": "valid",
            "strict_authentication_alignment": False, "all_destinations_align": "no_clickable_links",
            "urls": [],
        }
        self.assertEqual(self.route(
            "non-spam", "Flight booking confirmation",
            "Your reservation is confirmed. PNR AB12CD. Departure 12 Dec 2026.",
            p3="phishing", rule_code="TRANSACTIONAL_EVENT", security_context=context,
        ), 'Primary')

    def test_authenticated_long_query_only_newsletter_routes_promotions_and_keeps_indicator(self):
        context = self._long_query_context()
        original_indicators = list(context["urls"][0]["indicators"])
        self.assertEqual(self.route(
            "non-spam", "Weekly newsletter: 20% off",
            "This issue has a seasonal sale. Shop now for a discount.",
            headers={"List-Unsubscribe": "<https://links.example.test/unsubscribe>"},
            security_context=context,
        ), "Primary")
        self.assertEqual(context["urls"][0]["indicators"], original_indicators)

    def test_long_query_only_does_not_block_complete_poc2_review_campaign(self):
        self.assertEqual(self.route(
            "review", "Weekly newsletter: 20% off",
            "This issue has a seasonal sale. Shop now for a discount.",
            headers={"List-Unsubscribe": "<https://links.example.test/unsubscribe>"},
            security_context=self._long_query_context(),
        ), "Primary")

    def test_long_query_safe_default_correspondence_routes_primary(self):
        self.assertEqual(self.route(
            "non-spam", "Notes from our meeting",
            "Thanks for the discussion. I will send the draft tomorrow.",
            security_context=self._long_query_context(),
        ), "Primary")

    def test_authenticated_long_query_only_receipt_routes_primary(self):
        self.assertEqual(self.route(
            "non-spam", "Payment completed",
            "Your payment was completed. Transaction reference TX-88321. Amount INR 750.",
            rule_code="TRANSACTIONAL_EVENT",
            security_context=self._long_query_context(),
        ), "Primary")

    def test_long_query_only_does_not_suppress_separate_sender_warning(self):
        context = self._long_query_context()
        context["all_destinations_align"] = False
        context["sender_indicators"] = ["Reply-To domain mismatch"]
        self.assertEqual(self.route(
            "non-spam", "Payment completed",
            "Your payment was completed. Transaction reference TX-88321. Amount INR 750.",
            rule_code="TRANSACTIONAL_EVENT", security_context=context,
        ), 'Primary')

    def test_missing_dmarc_header_from_does_not_make_long_query_alone_review(self):
        self.assertEqual(self.route(
            "non-spam", "Payment completed",
            "Your payment was completed. Transaction reference TX-88321. Amount INR 750.",
            rule_code="TRANSACTIONAL_EVENT",
            headers={"Authentication-Results": (
                "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
                "dmarc=pass"
            )},
            security_context=self._long_query_context(),
        ), "Primary")

    def test_long_query_exception_rejects_other_url_indicators(self):
        cases = (
            ("deep subdomain", ["URL has an unusually long query string", "URL has an unusually deep subdomain structure"], True),
            ("shortened URL", ["URL has an unusually long query string", "URL uses a public shortening service; final destination is unverified"], True),
            ("redirect parameter", ["URL has an unusually long query string", "URL contains a redirect-style parameter; its destination was not followed"], True),
            ("display mismatch", ["URL has an unusually long query string", "Displayed link text points to a different domain than the destination"], True),
            ("non-HTTPS", ["URL has an unusually long query string", "URL does not use HTTPS"], False),
        )
        for name, indicators, https in cases:
            with self.subTest(name=name):
                self.assertEqual(self.route(
                    "non-spam", "Payment completed",
                    "Your payment was completed. Transaction reference TX-88321. Amount INR 750.",
                    rule_code="TRANSACTIONAL_EVENT",
                    security_context=self._long_query_context(indicators=indicators, https=https),
                ), 'Primary')

    def test_long_query_exception_rejects_poc3_phishing_and_security_rules(self):
        self.assertEqual(self.route(
            "non-spam", "Payment completed",
            "Your payment was completed. Transaction reference TX-88321. Amount INR 750.",
            p3="phishing", rule_code="TRANSACTIONAL_EVENT",
            security_context=self._long_query_context(p3="phishing"),
        ), "Primary")
        self.assertEqual(self.route(
            "non-spam", "Payment completed",
            "Your payment was completed. Transaction reference TX-88321. Amount INR 750.",
            rule_code="TRANSACTIONAL_EVENT",
            security_context=self._long_query_context(p3_rules=[{"id": "POC3_R2"}]),
        ), "Primary")

    def test_long_query_exception_rejects_auth_failure_transaction_review_and_credential_cue(self):
        auth_failure = {"spf": "fail", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"}
        cases = (
            ("auth failure", self._long_query_context(authentication=auth_failure), "Your payment is complete. Reference TX-88321. Amount INR 750."),
            ("transaction review", self._long_query_context(transaction_review=True), "Your payment is complete. Reference TX-88321. Amount INR 750."),
            ("credential request", self._long_query_context(credential_request=True), "Send your password to complete the account update."),
        )
        for name, context, body in cases:
            with self.subTest(name=name):
                self.assertEqual(self.route(
                    "non-spam", "Payment completed", body,
                    rule_code="TRANSACTIONAL_EVENT", security_context=context,
                ), "Phishing" if name == "credential request" else "Primary")

    def test_clean_personal_correspondence_resolves_review_band_and_unknown_auth(self):
        context = {
            "poc3_rules": [], "combined_classification": "Legitimate",
            "transaction_review_applied": False, "risk_score": 0, "risk_level": "low",
            "security_risk_points": 0,
            "authentication": {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown"},
            "sender_indicators": [], "sender_domain_syntax": "valid",
            "strict_authentication_alignment": False, "all_destinations_align": "no_clickable_links",
            "urls": [],
        }
        self.assertEqual(self.route(
            "review", "Thanks for your message",
            "Thanks for your note about the project. Let's talk soon next week.",
            security_context=context, raw_prediction="spam", decision_score=0.08,
        ), "Primary")

    def test_bulk_or_partial_spam_evidence_inside_review_band_stays_review(self):
        context = {
            "poc3_rules": [], "combined_classification": "Legitimate",
            "transaction_review_applied": False, "risk_score": 0, "risk_level": "low",
            "security_risk_points": 0,
            "authentication": {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown"},
            "sender_indicators": [], "sender_domain_syntax": "valid",
            "strict_authentication_alignment": False, "all_destinations_align": "no_clickable_links",
            "urls": [],
        }
        self.assertEqual(self.route(
            "review", "Routine message", "A general update for your records.",
            spam_evidence={"unsolicited_intent": False, "promotional_offer": False,
                           "call_to_action": False, "bulk_distribution": True},
            security_context=context, raw_prediction="non-spam", decision_score=0.08,
        ), 'Primary')

    def test_uncorroborated_personal_wording_does_not_auto_route_primary(self):
        context = {
            "poc3_rules": [], "combined_classification": "Legitimate",
            "transaction_review_applied": False, "risk_score": 0, "risk_level": "low",
            "security_risk_points": 0,
            "authentication": {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown"},
            "sender_indicators": [], "sender_domain_syntax": "valid",
            "strict_authentication_alignment": False, "all_destinations_align": "no_clickable_links",
            "urls": [],
        }
        self.assertEqual(self.route(
            "review", "A note", "Hello, hope you are well.",
            security_context=context, raw_prediction="non-spam", decision_score=0.08,
        ), 'Primary')


    @staticmethod
    def _verified_esp_context(*, indicators=None, authentication=None, p3_rules=None,
                              transaction_review=False):
        context = InboxTabRoutingTests._strict_review_context(
            transaction_review=transaction_review, p3_rules=p3_rules,
        )
        context.update({
            "combined_classification": "Legitimate",
            "risk_score": 8 if indicators else 0,
            "risk_level": "low",
            "security_risk_points": 8 if indicators else 0,
            "authentication": authentication or {
                "spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned",
            },
            "sender_domain": "example.test",
            "sender_domain_syntax": "valid",
            "sender_indicators": [],
            "all_destinations_align": False,
            "urls": [{
                "destination": "https://ct.sendgrid.net/ls/click?tracking_id=opaque-token",
                "domain": "ct.sendgrid.net",
                "https": True,
                "clickable": True,
                "indicators": list(indicators or []),
            }],
            "transaction_review_applied": transaction_review,
            "credential_request": False,
        })
        return context

    def test_verified_sendgrid_tracking_newsletter_routes_promotions(self):
        context = self._verified_esp_context()
        self.assertEqual(self.route(
            "non-spam", "Weekly newsletter: 20% off",
            "This week's newsletter has a seasonal sale. Claim your offer and shop now. Unsubscribe.",
            headers={"List-Unsubscribe": "<https://example.test/unsubscribe>"},
            security_context=context,
        ), "Primary")
        self.assertEqual(context["urls"][0]["destination"],
                         "https://ct.sendgrid.net/ls/click?tracking_id=opaque-token")

    def test_verified_sendgrid_tracking_transaction_receipt_routes_primary(self):
        self.assertEqual(self.route(
            "non-spam", "Payment completed",
            "Your payment is complete. Transaction reference TX-48172. Amount INR 820.",
            rule_code="TRANSACTIONAL_EVENT",
            security_context=self._verified_esp_context(),
        ), "Primary")

    @staticmethod
    def _external_https_context(destination, *, indicators=None, p3_rules=None,
                                authentication=None, transaction_review=False):
        context = InboxTabRoutingTests._verified_esp_context(
            indicators=indicators, p3_rules=p3_rules,
            authentication=authentication, transaction_review=transaction_review,
        )
        context["urls"][0].update({
            "destination": destination,
            "domain": security_analysis.urlsplit(destination).hostname,
        })
        context["all_destinations_align"] = False
        if indicators:
            context["security_risk_points"] = 8 * len(indicators)
            context["risk_score"] = 8 * len(indicators)
        if p3_rules:
            context["security_risk_points"] += 10
            context["risk_score"] += 10
        if transaction_review:
            context["combined_classification"] = "Review"
            context["risk_score"] = max(context["risk_score"], 20)
        return context

    def test_external_https_social_link_allows_correspondence_primary(self):
        self.assertEqual(self.route(
            "non-spam", "Follow-up from the project group",
            "Thanks for the call. I will send the project draft tomorrow. Our public group page is "
            "https://social.example.net/groups/project.",
            security_context=self._external_https_context(
                "https://social.example.net/groups/project",
            ),
        ), "Primary")

    def test_external_https_campaign_link_routes_corrobated_promotion(self):
        context = self._external_https_context(
            "https://campaign-links.example.org/c/weekly-edition",
        )
        self.assertEqual(self.route(
            "non-spam", "Weekly newsletter: seasonal offers",
            "This weekly newsletter features a seasonal sale. Explore offers and shop now. "
            "Manage preferences at any time.",
            headers={"List-ID": "<weekly.example.test>"},
            security_context=context,
        ), "Primary")

    def test_external_https_transaction_receipt_routes_primary(self):
        self.assertEqual(self.route(
            "non-spam", "Transfer completed",
            "Your transfer was completed. Reference TX-584921. Amount INR 1,250. "
            "View the receipt at https://payments.example.org/receipt/TX-584921.",
            rule_code="TRANSACTIONAL_EVENT",
            security_context=self._external_https_context(
                "https://payments.example.org/receipt/TX-584921",
            ),
        ), "Primary")

    def test_account_action_to_external_https_url_without_purpose_remains_review(self):
        context = self._external_https_context(
            "https://unrelated.example.org/verify", p3_rules=[{"id": "POC3_R2", "reason": "action mismatch"}],
        )
        self.assertEqual(self.route(
            "non-spam", "Account verification",
            "Review your account at https://unrelated.example.org/verify.",
            security_context=context,
        ), 'Primary')

    def test_external_https_mismatch_with_other_poc3_rule_remains_blocked(self):
        context = self._external_https_context(
            "https://social.example.org/post", p3_rules=[{"id": "POC3_R3", "reason": "sender signal"}],
        )
        self.assertEqual(self.route(
            "non-spam", "Project update",
            "Thanks for the update. I will send the draft tomorrow.",
            security_context=context,
        ), 'Primary')

    def test_external_https_mismatch_with_risky_url_indicator_remains_review(self):
        blocked = (
            "Displayed link text points to a different domain than the destination",
            "URL uses a public shortening service; final destination is unverified",
            "URL contains a redirect-style parameter; its destination was not followed",
            "URL does not use HTTPS",
            "URL has an unusually deep subdomain structure",
            "URL uses a direct IP address",
            "URL contains an IDN/Punycode hostname",
        )
        for indicator in blocked:
            with self.subTest(indicator=indicator):
                context = self._external_https_context(
                    "https://external.example.org/path", indicators=[indicator],
                )
                self.assertEqual(self.route(
                    "non-spam", "Project update",
                    "Thanks for the update. I will send the draft tomorrow.",
                    security_context=context,
                ), 'Primary')

    def test_external_https_mismatch_requires_explicit_passing_authentication(self):
        unknown = {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown"}
        self.assertEqual(self.route(
            "non-spam", "Weekly newsletter: 20% off",
            "This newsletter has a seasonal sale. Claim the offer and shop now. Unsubscribe.",
            headers={"List-Unsubscribe": "<https://sender.example.test/unsubscribe>"},
            security_context=self._external_https_context(
                "https://campaign.example.org/c/offer", authentication=unknown,
            ),
        ), 'Primary')

    def test_external_https_mismatch_preserves_poc2_review_spam_and_transaction_review(self):
        context = self._external_https_context("https://campaign.example.org/c/offer")
        promo = ("Weekly newsletter: 20% off", "This newsletter has a seasonal sale. "
                 "Claim the offer and shop now. Unsubscribe.")
        self.assertEqual(self.route(
            "review", *promo,
            headers={"List-Unsubscribe": "<https://sender.example.test/unsubscribe>"},
            security_context=context,
        ), "Primary")
        self.assertEqual(self.route(
            "spam", *promo,
            headers={"List-Unsubscribe": "<https://sender.example.test/unsubscribe>"},
            security_context=context,
            spam_evidence={"unsolicited_intent": True, "promotional_offer": True,
                           "call_to_action": True, "bulk_distribution": True},
        ), "Spam")
        transaction_context = self._external_https_context(
            "https://payments.example.org/receipt", transaction_review=True,
        )
        self.assertEqual(self.route(
            "non-spam", "Payment completed",
            "Your payment is complete. Reference TX-722812. Amount INR 900.",
            security_context=transaction_context,
        ), 'Primary')

    @staticmethod
    def _zero_link_ml_context(*, p3="legitimate", authentication=None, p2="non-spam",
                              purpose="personal", rules=None, attachments=0):
        context = InboxTabRoutingTests._strict_review_context(
            p3_rules=rules,
            authentication=authentication or {
                "spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned",
            },
        )
        context.update({
            "combined_classification": "Phishing" if p3 == "phishing" else "Legitimate",
            "risk_score": 20 if p3 == "phishing" else 0,
            "risk_level": "low",
            "security_risk_points": 0,
            "urls": [],
            "all_destinations_align": "no_clickable_links",
            "attachment_count": attachments,
            "sender_indicators": [],
            "credential_request": False,
            "transaction_review_applied": False,
        })
        return context

    def test_zero_link_zero_attachment_legitimate_personal_correspondence_routes_primary(self):
        unknown_auth = {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown"}
        self.assertEqual(self.route(
            "non-spam", "Following up on our meeting",
            "Thanks for your message about the project. I will send the draft tomorrow.",
            headers={},
            security_context=self._zero_link_ml_context(authentication=unknown_auth),
        ), "Primary")

    def test_zero_link_zero_attachment_corroborated_promotion_routes_promotions(self):
        unknown_auth = {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown"}
        self.assertEqual(self.route(
            "non-spam", "Weekly newsletter: seasonal collection",
            "In this issue, explore our new arrivals and recommended picks. Manage preferences.",
            headers={},
            security_context=self._zero_link_ml_context(authentication=unknown_auth),
        ), "Primary")

    def test_zero_link_unknown_purpose_remains_review(self):
        unknown_auth = {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown"}
        self.assertEqual(self.route(
            "non-spam", "A short update", "Please see the information below.",
            headers={},
            security_context=self._zero_link_ml_context(authentication=unknown_auth),
        ), 'Primary')

    def test_zero_link_clearance_rejects_attachments_and_explicit_auth_failure(self):
        unknown_auth = {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown"}
        self.assertEqual(self.route(
            "non-spam", "Following up on our meeting",
            "Thanks for your message about the project. I will send the draft tomorrow.",
            headers={}, security_context=self._zero_link_ml_context(
                authentication=unknown_auth, attachments=1,
            ),
        ), "Primary")
        failed_auth = {"spf": "fail", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"}
        self.assertEqual(self.route(
            "non-spam", "Following up on our meeting",
            "Thanks for your message about the project. I will send the draft tomorrow.",
            headers={"Authentication-Results": (
                "mx; spf=fail smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
                "dmarc=pass header.from=example.test"
            )}, security_context=self._zero_link_ml_context(authentication=failed_auth),
        ), 'Primary')

    def test_zero_link_credential_and_otp_lure_remains_phishing(self):
        self.assertEqual(self.route(
            "non-spam", "Account security notice",
            "Send us your OTP and recovery code immediately to restore payment access.",
            headers={},
            security_context=self._zero_link_ml_context(),
        ), "Phishing")

    def test_zero_link_ml_only_phishing_with_strong_auth_and_purpose_can_resolve(self):
        context = self._zero_link_ml_context(p3="phishing")
        self.assertEqual(self.route(
            "non-spam", "Following up on our meeting",
            "Thanks for your message about the project. I will send the draft tomorrow.",
            p3="phishing",
            security_context=context,
        ), "Primary")

    def test_zero_link_ml_only_phishing_missing_or_misaligned_auth_stays_review(self):
        cases = (
            ("missing", {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown"}, {}),
            ("misaligned", {"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "mismatch"}, {
                "Authentication-Results": (
                    "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
                    "dmarc=pass header.from=other.test"
                ),
            }),
        )
        for name, authentication, headers in cases:
            with self.subTest(name=name):
                self.assertEqual(self.route(
                    "non-spam", "Following up on our meeting",
                    "Thanks for your message about the project. I will send the draft tomorrow.",
                    p3="phishing", headers=headers,
                    security_context=self._zero_link_ml_context(
                        p3="phishing", authentication=authentication,
                    ),
                ), 'Primary')

    def test_zero_link_ml_only_phishing_corroborated_newsletter_routes_promotions(self):
        context = self._zero_link_ml_context(p3="phishing")
        self.assertEqual(self.route(
            "non-spam", "Weekly newsletter: seasonal collection",
            "In this issue, explore our new arrivals and recommended picks. Manage preferences.",
            headers={"Authentication-Results": (
                "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
                "dmarc=pass header.from=example.test"
            )},
            p3="phishing", security_context=context,
        ), "Primary")

    def test_zero_link_ml_only_phishing_without_corroborated_purpose_remains_review(self):
        context = self._zero_link_ml_context(p3="phishing")
        self.assertEqual(self.route(
            "non-spam", "A short update", "Please see the information below.",
            p3="phishing", security_context=context,
        ), 'Primary')

    def test_zero_link_clearance_preserves_poc2_review_spam_and_poc3_rules(self):
        personal = ("Following up on our meeting",
                    "Thanks for your message about the project. I will send the draft tomorrow.")
        self.assertEqual(self.route(
            "review", "A short update", "Please see the information below.", headers={},
            security_context=self._zero_link_ml_context(),
        ), 'Primary')
        self.assertEqual(self.route(
            "spam", "Unsolicited campaign", "A mass campaign with a deal. Shop now.",
            headers={}, security_context=self._zero_link_ml_context(),
            spam_evidence={"unsolicited_intent": True, "promotional_offer": True,
                           "call_to_action": True, "bulk_distribution": True},
        ), "Spam")
        self.assertEqual(self.route(
            "non-spam", *personal, headers={},
            security_context=self._zero_link_ml_context(
                rules=[{"id": "POC3_R3", "reason": "synthetic sender threat"}],
            ),
        ), "Primary")

    @staticmethod
    def _sender_role_ml_context(sender_address, *, authentication=None, rules=None,
                                sender_indicators=None, p2="non-spam"):
        context = InboxTabRoutingTests._zero_link_ml_context(
            p3="phishing", p2=p2, authentication=authentication,
            rules=rules,
        )
        context["sender_address"] = sender_address
        context["sender_indicators"] = sender_indicators or []
        return context

    def test_sender_role_offers_with_aligned_auth_and_promo_content_routes_ml_only_to_promotions(self):
        sender = "offers@example.test"
        context = self._sender_role_ml_context(sender)
        headers = {"Authentication-Results": (
            "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
            "dmarc=pass header.from=example.test"
        )}
        self.assertEqual(self.route(
            "non-spam", "Weekly newsletter: new arrivals",
            "This newsletter features new arrivals and a seasonal collection. Explore the offers.",
            headers=headers, p3="phishing", security_context=context,
            sender_address=sender,
        ), "Primary")
        self.assertEqual(context["sender_role_evidence"]["role"], "broadcast_promotional")
        self.assertEqual(context["sender_role_evidence"]["authentication_status"], "verified_aligned")
        self.assertTrue(context["sender_role_evidence"]["routing_eligible"])

    def test_sender_role_alerts_with_aligned_auth_and_operational_content_routes_ml_only_to_primary(self):
        sender = "alerts@example.test"
        context = self._sender_role_ml_context(sender)
        headers = {"Authentication-Results": (
            "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
            "dmarc=pass header.from=example.test"
        )}
        self.assertEqual(self.route(
            "non-spam", "Payment completed",
            "Your payment was completed. Reference TX-482901. Amount INR 1,250.",
            headers=headers, p3="phishing", security_context=context,
            sender_address=sender,
        ), "Primary")
        self.assertEqual(context["sender_role_evidence"]["role"], "operational_transactional")
        self.assertTrue(context["sender_role_evidence"]["routing_eligible"])

    def test_sender_roles_do_not_clear_missing_or_unaligned_dmarc(self):
        cases = (
            ("offers@example.test", "Weekly newsletter: new arrivals",
             "This newsletter features new arrivals and a seasonal collection. Explore the offers."),
            ("alerts@example.test", "Payment completed",
             "Your payment was completed. Reference TX-482901. Amount INR 1,250."),
        )
        for sender, subject, body in cases:
            with self.subTest(sender=sender, auth="missing"):
                context = self._sender_role_ml_context(
                    sender, authentication={"spf": "unknown", "dkim": "unknown",
                                            "dmarc": "unknown", "alignment": "unknown"},
                )
                self.assertEqual(self.route(
                    "non-spam", subject, body, headers={}, p3="phishing",
                    security_context=context, sender_address=sender,
                ), 'Primary')
                self.assertFalse(context["sender_role_evidence"]["authenticated_aligned"])
            with self.subTest(sender=sender, auth="unaligned"):
                context = self._sender_role_ml_context(
                    sender, authentication={"spf": "pass", "dkim": "pass",
                                            "dmarc": "pass", "alignment": "mismatch"},
                )
                self.assertEqual(self.route(
                    "non-spam", subject, body,
                    headers={"Authentication-Results": (
                        "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
                        "dmarc=pass header.from=other.test"
                    )}, p3="phishing", security_context=context,
                    sender_address=sender,
                ), 'Primary')

    def test_sender_roles_do_not_override_poc3_rules_credentials_or_sender_warnings(self):
        cases = (
            ("offers@example.test", "Weekly newsletter: 20% off",
             "A seasonal newsletter has 20% off selected items. Shop now.",
             {"poc3_rules": [{"id": "POC3_R2", "reason": "synthetic mismatch"}]} , "Primary"),
            ("alerts@example.test", "Account security notice",
             "Enter your OTP and password immediately to restore account access.",
             {"poc3_rules": [{"id": "POC3_R4", "reason": "synthetic credential harvesting"}]}, "Phishing"),
            ("alerts@example.test", "Payment completed",
             "Your payment was completed. Reference TX-482901. Amount INR 1,250.",
             {"sender_indicators": ["Reply-To domain differs from the From domain"]}, "Primary"),
        )
        for sender, subject, body, overrides, expected in cases:
            with self.subTest(sender=sender, subject=subject):
                context = self._sender_role_ml_context(sender)
                context.update(overrides)
                self.assertEqual(self.route(
                    "non-spam", subject, body, p3="phishing",
                    security_context=context, sender_address=sender,
                ), expected)

    def test_contextual_purpose_resolves_poc2_review_but_preserves_complete_spam_policy(self):
        sender = "offers@example.test"
        context = self._sender_role_ml_context(sender, p2="review")
        self.assertEqual(self.route(
            "review", "Weekly newsletter: 20% off",
            "This newsletter features a seasonal offer. Shop now.",
            p3="phishing", security_context=context, sender_address=sender,
        ), "Primary")
        self.assertEqual(context["routing_reason_code"], 'CLASSIFY_PRIMARY_CONTEXTUAL_PURPOSE')
        self.assertEqual(self.route(
            "spam", "Unsolicited bulk deal", "You never requested this promotion. Claim the offer and shop now.",
            p3="phishing", security_context=self._sender_role_ml_context(sender),
            sender_address=sender,
            spam_evidence={"unsolicited_intent": True, "promotional_offer": True,
                           "call_to_action": True, "bulk_distribution": True},
        ), "Spam")

    def test_sender_role_content_conflict_remains_review(self):
        sender = "offers@example.test"
        context = self._sender_role_ml_context(sender)
        self.assertEqual(self.route(
            "non-spam", "Payment completed",
            "Your payment was completed. Reference TX-482901. Amount INR 1,250.",
            p3="phishing", security_context=context, sender_address=sender,
        ), 'Primary')
        self.assertFalse(context["sender_role_evidence"]["routing_eligible"])

    def test_sender_role_is_exact_case_insensitive_and_unknown_for_bad_addresses(self):
        auth = {"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"}
        headers = {"Authentication-Results": (
            "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
            "dmarc=pass header.from=example.test"
        )}
        exact = security_analysis._sender_role_signal(
            "Display Name <OFFERS@example.test>", auth, headers, "example.test",
        )
        substring = security_analysis._sender_role_signal(
            "salesoffers@example.test", auth, headers, "example.test",
        )
        display_only = security_analysis._sender_role_signal(
            "Offers <person@example.test>", auth, headers, "example.test",
        )
        malformed = security_analysis._sender_role_signal(
            "offers at example.test", auth, headers, "example.test",
        )
        missing = security_analysis._sender_role_signal(
            "", auth, headers, "example.test",
        )
        self.assertEqual(exact["role"], "broadcast_promotional")
        self.assertEqual(exact["role_token"], "offers")
        for result in (substring, display_only, malformed, missing):
            self.assertEqual(result["role"], "unknown")
            self.assertFalse(result["authenticated_aligned"])

    def test_sender_role_signal_covers_all_configured_exact_local_parts(self):
        auth = {"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"}
        headers = {"Authentication-Results": (
            "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
            "dmarc=pass header.from=example.test"
        )}
        operational = (
            "noreply", "no-reply", "alerts", "security", "billing", "receipts",
            "orders", "bookings", "notifications", "support",
        )
        broadcast = (
            "newsletter", "offers", "deals", "promotions", "promo", "marketing",
            "campaigns", "digest", "store", "shop",
        )
        for token in operational:
            with self.subTest(token=token):
                signal = security_analysis._sender_role_signal(
                    f"{token}@example.test", auth, headers, "example.test",
                )
                self.assertEqual(signal["role"], "operational_transactional")
                self.assertTrue(signal["authenticated_aligned"])
        for token in broadcast:
            with self.subTest(token=token):
                signal = security_analysis._sender_role_signal(
                    f"{token}@example.test", auth, headers, "example.test",
                )
                self.assertEqual(signal["role"], "broadcast_promotional")
                self.assertTrue(signal["authenticated_aligned"])
        dmarc_missing = security_analysis._sender_role_signal(
            "offers@example.test", auth, {}, "example.test",
        )
        self.assertFalse(dmarc_missing["authenticated_aligned"])

    def test_verified_sendgrid_tracking_long_query_preserves_audit_indicator(self):
        indicator = "URL has an unusually long query string"
        context = self._verified_esp_context(indicators=[indicator])
        context["urls"][0]["destination"] = (
            "https://ct.sendgrid.net/ls/click?tracking_id=" + "x" * 270
        )
        context["security_risk_points"] = 8
        context["risk_score"] = 8
        self.assertEqual(self.route(
            "non-spam", "Weekly newsletter: 20% off",
            "This newsletter includes a limited-time offer. Shop now. Unsubscribe.",
            headers={"List-Unsubscribe": "<https://example.test/unsubscribe>"},
            security_context=context,
        ), "Primary")
        self.assertEqual(context["urls"][0]["indicators"], [indicator])

    def test_esp_tracking_exception_rejects_unaligned_authentication(self):
        authentication = {"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "mismatch"}
        self.assertEqual(self.route(
            "non-spam", "Weekly newsletter: 20% off",
            "This newsletter has a seasonal sale. Claim the offer and shop now. Unsubscribe.",
            headers={"Authentication-Results": (
                "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
                "dmarc=pass header.from=unrelated.test"
            )},
            security_context=self._verified_esp_context(authentication=authentication),
        ), 'Primary')

    def test_esp_tracking_exception_rejects_any_explicit_auth_failure(self):
        self.assertEqual(self.route(
            "non-spam", "Weekly newsletter: 20% off",
            "This newsletter has a seasonal sale. Claim the offer and shop now. Unsubscribe.",
            headers={"Authentication-Results": (
                "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
                "dmarc=pass header.from=example.test; dmarc=fail header.from=unrelated.test"
            )},
            security_context=self._verified_esp_context(),
        ), 'Primary')

    def test_esp_campaign_with_only_poc3_r2_weak_signal_can_route_promotions(self):
        context = self._verified_esp_context(p3_rules=[{"id": "POC3_R2", "reason": "mismatch"}])
        context["security_risk_points"] = 10
        context["risk_score"] = 10
        self.assertEqual(self.route(
            "non-spam", "Weekly newsletter: 20% off",
            "This newsletter has a seasonal sale. Claim the offer and shop now. Unsubscribe.",
            headers={"List-Unsubscribe": "<https://example.test/unsubscribe>"},
            security_context=context,
        ), "Primary")
        context["poc3_rules"] = [{"id": "POC3_R4", "reason": "confirmed spoofing"}]
        context["combined_classification"] = "Phishing"
        context["confirmed_phishing_evidence"] = True
        self.assertEqual(self.route(
            "non-spam", "Weekly newsletter: 20% off",
            "This newsletter has a seasonal sale. Claim the offer and shop now. Unsubscribe.",
            headers={"List-Unsubscribe": "<https://example.test/unsubscribe>"},
            security_context=context,
        ), "Phishing")

    def test_external_third_party_https_destination_passes_only_with_full_safety_context(self):
        context = self._verified_esp_context()
        context["urls"][0]["destination"] = "https://tracker.unknown.test/click?id=opaque-token"
        context["urls"][0]["domain"] = "tracker.unknown.test"
        self.assertEqual(self.route(
            "non-spam", "Weekly newsletter: 20% off",
            "This newsletter has a seasonal sale. Claim the offer and shop now. Unsubscribe.",
            headers={"List-Unsubscribe": "<https://example.test/unsubscribe>"},
            security_context=context,
        ), "Primary")

    def test_esp_tracking_exception_rejects_active_transaction_review(self):
        context = self._verified_esp_context(transaction_review=True)
        context["combined_classification"] = "Review"
        context["risk_score"] = 20
        self.assertEqual(self.route(
            "non-spam", "Payment completed",
            "Your payment is complete. Transaction reference TX-48172. Amount INR 820.",
            rule_code="TRANSACTIONAL_EVENT", security_context=context,
        ), 'Primary')

    def test_esp_tracking_exception_rejects_poc3_ml_phishing_prediction(self):
        context = self._verified_esp_context()
        context["combined_classification"] = "Phishing"
        context["risk_score"] = 20
        self.assertEqual(self.route(
            "non-spam", "Weekly newsletter: 20% off",
            "This newsletter has a seasonal sale. Claim the offer and shop now. Unsubscribe.",
            p3="phishing", headers={"List-Unsubscribe": "<https://example.test/unsubscribe>"},
            security_context=context,
        ), 'Primary')

    def test_esp_tracking_exception_does_not_suppress_high_risk_url_indicators(self):
        indicators = (
            "URL uses a public shortening service; final destination is unverified",
            "URL contains a redirect-style parameter; its destination was not followed",
        )
        for indicator in indicators:
            with self.subTest(indicator=indicator):
                context = self._verified_esp_context(indicators=[indicator])
                context["security_risk_points"] = 8
                context["risk_score"] = 8
                self.assertEqual(self.route(
                    "non-spam", "Weekly newsletter: 20% off",
                    "This newsletter has a seasonal sale. Claim the offer and shop now. Unsubscribe.",
                    headers={"List-Unsubscribe": "<https://example.test/unsubscribe>"},
                    security_context=context,
                ), 'Primary')

    def test_esp_tracking_exception_preserves_poc2_review_and_spam_safeguards(self):
        context = self._verified_esp_context()
        self.assertEqual(self.route(
            "review", "Weekly newsletter: 20% off",
            "This newsletter has a seasonal sale. Claim the offer and shop now. Unsubscribe.",
            headers={"List-Unsubscribe": "<https://example.test/unsubscribe>"},
            security_context=context,
        ), "Primary")
        self.assertEqual(self.route(
            "spam", "Weekly newsletter: 20% off",
            "This newsletter has a seasonal sale. Claim the offer and shop now. Unsubscribe.",
            headers={"List-Unsubscribe": "<https://example.test/unsubscribe>"},
            security_context=context,
            spam_evidence={"unsolicited_intent": True, "promotional_offer": True,
                           "call_to_action": True, "bulk_distribution": True},
        ), "Spam")


    def test_natural_debit_credit_and_transfer_wording_requires_transaction_details(self):
        cases = [
            (
                "Funds credited to your account",
                "Funds were credited to your account. Reference UTR-829104. Amount INR 2,450.",
            ),
            (
                "IMPS transfer posted",
                "Your IMPS transfer was posted. Transaction ID IMPS-551902. Amount INR 850.",
            ),
            (
                "Salary credit notice",
                "Your account was credited. Reference PAY-202611. Amount INR 42,000.",
            ),
        ]
        for subject, body in cases:
            with self.subTest(subject=subject):
                self.assertEqual(self.route("review", subject, body), "Primary")

    def test_corroborated_utility_invoice_and_booking_patterns_route_primary(self):
        cases = [
            (
                "Electricity bill generated",
                "Your electricity bill was generated for the May billing period. "
                "Consumer number CUST-552901. Amount due INR 1,230 by 12 June.",
            ),
            (
                "Hotel reservation confirmed",
                "Your hotel reservation is confirmed. Booking reference HTL-711204. "
                "Check-in is on 18 June 2026 at the city-center property.",
            ),
            (
                "Train ticket issued",
                "Your train ticket is available. PNR 64291873. Departure is on 20 June 2026.",
            ),
        ]
        for subject, body in cases:
            with self.subTest(subject=subject):
                self.assertEqual(self.route("review", subject, body), "Primary")

    def test_primary_purpose_can_combine_subject_event_with_body_status_and_detail(self):
        auth_headers = {"Authentication-Results": (
            "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
            "dmarc=pass header.from=example.test"
        )}
        cases = (
            (
                "Flight booking",
                "Confirmed. PNR AB1234. Departure is on 18 June 2026.",
                "CLASSIFY_PRIMARY_CONTEXTUAL_PURPOSE",
            ),
            (
                "Return update",
                "Processed. Return reference RET-82314. Amount INR 760.",
                "CLASSIFY_PRIMARY_CONTEXTUAL_PURPOSE",
            ),
        )
        for subject, body, expected_reason in cases:
            with self.subTest(purpose=subject):
                context = self._strict_review_context()
                result = security_analysis.classify_email({
                    "poc2_result": {
                        "prediction": "review", "final_prediction": "review",
                        "spam_evidence": {
                            "unsolicited_intent": False, "promotional_offer": False,
                            "call_to_action": False, "bulk_distribution": False,
                        },
                    },
                    "poc3_result": {"prediction": "legitimate", "decision_score": -0.2},
                    "subject": subject,
                    "body": body,
                    "headers": auth_headers,
                    "security_context": context,
                })
                self.assertEqual(result["classification"], "Safe")
                self.assertEqual(result["routing_reason_code"], expected_reason)
                self.assertEqual(
                    security_analysis.CLASSIFICATION_TO_INBOX_TAB[result["classification"]],
                    "Primary",
                )

    def test_corroborated_support_case_uses_event_and_independent_reference(self):
        context = self._strict_review_context()
        result = security_analysis.classify_email({
            "poc2_result": {
                "prediction": "review", "final_prediction": "review",
                "spam_evidence": {
                    "unsolicited_intent": False, "promotional_offer": False,
                    "call_to_action": False, "bulk_distribution": False,
                },
            },
            "poc3_result": {"prediction": "legitimate", "decision_score": -0.2},
            "subject": "Support ticket update",
            "body": "Your case was resolved. Ticket reference SUP-48291.",
            "headers": {"Authentication-Results": (
                "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
                "dmarc=pass header.from=example.test"
            )},
            "security_context": context,
        })
        self.assertEqual(result["classification"], "Safe")
        self.assertEqual(result["routing_reason_code"], 'CLASSIFY_PRIMARY_CONTEXTUAL_PURPOSE')
        self.assertEqual(
            security_analysis.CLASSIFICATION_TO_INBOX_TAB[result["classification"]],
            "Primary",
        )

    def test_support_words_without_case_event_and_detail_do_not_establish_purpose(self):
        context = self._strict_review_context()
        result = security_analysis.classify_email({
            "poc2_result": {
                "prediction": "review", "final_prediction": "review",
                "spam_evidence": {
                    "unsolicited_intent": False, "promotional_offer": False,
                    "call_to_action": False, "bulk_distribution": False,
                },
            },
            "poc3_result": {"prediction": "legitimate", "decision_score": -0.2},
            "subject": "Customer support update",
            "body": "Please review the information in our service portal.",
            "headers": {"Authentication-Results": (
                "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
                "dmarc=pass header.from=example.test"
            )},
            "security_context": context,
        })
        self.assertEqual(result["classification"], 'Safe')
        self.assertEqual(result["routing_reason_code"], "CLASSIFY_PRIMARY_DEFAULT")
        self.assertEqual(
            security_analysis.CLASSIFICATION_TO_INBOX_TAB[result["classification"]],
            "Primary",
        )

    def test_corroborated_support_purpose_does_not_clear_high_risk_url(self):
        context = self._strict_review_context(urls=[{
            "destination": "http://untrusted.example.invalid/ticket",
            "https": False,
            "clickable": True,
            "indicators": ["URL does not use HTTPS"],
        }])
        result = security_analysis.classify_email({
            "poc2_result": {
                "prediction": "non-spam", "final_prediction": "non-spam",
                "spam_evidence": {
                    "unsolicited_intent": False, "promotional_offer": False,
                    "call_to_action": False, "bulk_distribution": False,
                },
            },
            "poc3_result": {"prediction": "legitimate", "decision_score": -0.2},
            "subject": "Support ticket update",
            "body": "Your case was resolved. Ticket reference SUP-48291.",
            "headers": {"Authentication-Results": (
                "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
                "dmarc=pass header.from=example.test"
            )},
            "security_context": context,
        })
        self.assertEqual(result["classification"], 'Safe')
        self.assertEqual(result["routing_reason_code"], "CLASSIFY_PRIMARY_CONTEXTUAL_PURPOSE")
        self.assertEqual(
            security_analysis.CLASSIFICATION_TO_INBOX_TAB[result["classification"]],
            "Primary",
        )

    def test_service_purpose_words_do_not_clear_confirmed_phishing_evidence(self):
        context = self._strict_review_context(
            p3_rules=[{"id": "POC3_R5", "reason": "synthetic corroborated deceptive destination"}],
        )
        result = security_analysis.classify_email({
            "poc2_result": {
                "prediction": "non-spam", "final_prediction": "non-spam",
                "spam_evidence": {
                    "unsolicited_intent": False, "promotional_offer": False,
                    "call_to_action": False, "bulk_distribution": False,
                },
            },
            "poc3_result": {"prediction": "phishing", "decision_score": 0.8},
            "subject": "Support ticket update",
            "body": "Your case was resolved. Ticket reference SUP-48291. Provide your password to continue.",
            "security_context": context,
        })
        self.assertEqual(result["classification"], "Phishing")
        self.assertEqual(result["routing_reason_code"], "ROUTE_CONFIRMED_PHISHING")
        self.assertEqual(
            security_analysis.CLASSIFICATION_TO_INBOX_TAB[result["classification"]],
            "Phishing",
        )

    def test_academic_career_and_certificate_notices_need_event_details(self):
        cases = [
            (
                "Invigilation duty assignment confirmed",
                "Your invigilation duty is confirmed on 14 June 2026 at room B-204.",
            ),
            (
                "Internship interview scheduled",
                "Your internship interview is scheduled on 22 June 2026 at 10:30 AM. "
                "Position: research assistant.",
            ),
            (
                "Course completion certificate available",
                "Your course certificate is available. Certificate ID CERT-92041.",
            ),
        ]
        for subject, body in cases:
            with self.subTest(subject=subject):
                self.assertEqual(self.route("review", subject, body), "Primary")

    def test_delivered_code_with_expiry_is_distinguished_from_code_request(self):
        self.assertEqual(self.route(
            "review", "Sign-in verification code",
            "Your verification code is 583104. It expires in 10 minutes.",
            rule_code="ACCOUNT_VERIFICATION",
        ), "Primary")
        self.assertEqual(self.route(
            "review", "Urgent account check",
            "Send us your OTP 583104 within 10 minutes or access will be blocked.",
        ), "Phishing")

    def test_ordinary_authentication_messages_route_review_across_initial_categories(self):
        cases = [
            ("non-spam", "Instagram login code", "Your sign-in code is 482910. Do not share it.", "legitimate", None, "Primary"),
            ("non-spam", "Weekly newsletter", "This newsletter shares account tips. Your login code is 482910. Shop now and save 20%.", "legitimate", None, "Primary"),
            ("spam", "Bank transaction OTP", "Your transaction OTP is 482910.", "legitimate", {
                "unsolicited_intent": True, "promotional_offer": True,
                "call_to_action": True, "bulk_distribution": True,
            }, "Primary"),
            ("non-spam", "Canva sign-in code", "A new-device sign-in code was sent to your account.", "phishing", None, "Primary"),
        ]
        for prediction, subject, body, p3, evidence, expected in cases:
            with self.subTest(subject=subject, initial_p2=prediction, initial_p3=p3):
                self.assertEqual(self.route(
                    prediction, subject, body, p3=p3, spam_evidence=evidence,
                ), expected)

    def test_verification_purpose_is_brand_agnostic_and_requires_authentication_context(self):
        ordinary = [
            ("Instagram login OTP", "Your Instagram OTP is 481206. It expires in 5 minutes."),
            ("Application verification code", "We sent your verification code to sign in. It expires in 10 minutes."),
            ("Canva sign-in code", "Your sign-in code is 593184. Use it to access your account."),
            ("Bank transaction OTP", "Your OTP is 138402 to authorize this transaction."),
            ("UPI verification code", "Your UPI verification code is 750183. Do not share it."),
            ("College portal code", "A portal verification code was sent for your student login."),
            ("Password reset verification", "Use the password reset link to choose a new password."),
            ("New device login code", "Your new-device sign-in code is 205819."),
            ("Verify your email address", "Confirm your email address to complete registration."),
        ]
        for subject, body in ordinary:
            with self.subTest(subject=subject):
                self.assertEqual(self.route("non-spam", subject, body), "Primary")

    def test_confirmed_otp_harvesting_precedes_ordinary_verification_review(self):
        context = self._strict_review_context(p3_rules=[{
            "id": "POC3_R4", "reason": "synthetic credential-harvesting evidence",
        }])
        context.update({
            "confirmed_credential_harvesting": True,
            "combined_classification": "Phishing",
        })
        self.assertEqual(self.route(
            "non-spam", "Prize claim verification",
            "You won a gift card. Enter your OTP at the linked claim page to receive it.",
            p3="phishing", security_context=context,
        ), "Phishing")
        self.assertEqual(context.get("routing_reason_code"), "ROUTE_CONFIRMED_PHISHING")

    def test_ordinary_otp_is_safe_with_an_auditable_purpose_reason(self):
        context = self._strict_review_context()
        self.assertEqual(self.route(
            "non-spam", "Sign-in verification code",
            "Your login code is 219640. Do not share it.",
            security_context=context,
        ), "Primary")
        self.assertEqual(context.get("routing_reason_code"), 'CLASSIFY_PRIMARY_ORDINARY_OTP')
        self.assertIn("verification", context.get("routing_explanation", "").casefold())

    def test_ordinary_otp_requires_specific_code_delivery_evidence(self):
        self.assertTrue(security_analysis._is_ordinary_otp_delivery(
            "Sign-in code", "Your login code is 219640. Do not share it.",
        ))
        self.assertTrue(security_analysis._is_ordinary_otp_delivery(
            "Verification", "We sent you a verification code to complete sign-in.",
        ))
        self.assertTrue(security_analysis._is_authentication_verification_message(
            "Identity check", "Verify your identity to claim shipping.",
        ))
        self.assertFalse(security_analysis._is_ordinary_otp_delivery(
            "Identity check", "Verify your identity to claim shipping.",
        ))
        self.assertFalse(security_analysis._is_ordinary_otp_delivery(
            "Account notice", "Please verify your identity to continue.",
        ))

    def test_identity_verification_wording_does_not_suppress_corroborated_spam(self):
        context = self._strict_review_context()
        evidence = {
            "unsolicited_intent": True, "promotional_offer": True,
            "call_to_action": True, "bulk_distribution": True,
        }
        result = self.route(
            "spam", "Unrequested prize campaign",
            "You did not request this bulk promotion. Limited-time prize offer; shop now. "
            "Verify your identity to claim shipping.",
            headers={"List-ID": "<campaign.example.test>", "Precedence": "bulk"},
            spam_evidence=evidence, security_context=context,
        )
        self.assertEqual(result, "Spam")

    def test_confirmed_poc2_deceptive_prize_rule_precedes_ordinary_otp_safe_exception(self):
        context = self._strict_review_context(p3_rules=[{
            "id": "POC3_R2", "reason": "weak URL alignment signal",
        }])
        result = self.route(
            "spam", "Spin the wheel and claim your prize",
            "You won a phone. Verify your identity to claim shipping.",
            p3="phishing", rule_code="DECEPTIVE_PRIZE_REWARD_CLAIM",
            security_context=context,
        )
        self.assertEqual(result, "Spam")
        self.assertEqual(
            context.get("routing_reason_code"),
            "CLASSIFY_CONFIRMED_POC2_DECEPTIVE_SPAM",
        )

    def test_food_shopping_delivery_login_registration_and_reset_codes_route_primary_when_verified(self):
        cases = (
            ("Food order verification code", "Your verification code is 482910 for food order FD-281. It expires in 5 minutes."),
            ("Shopping purchase code", "Your verification code is 593184 for purchase order SH-218. Payment is complete."),
            ("Delivery handover code", "Your delivery handover OTP is 731602 for parcel DL-739. Share it with the courier at delivery."),
            ("Account login code", "Your sign-in code is 205819 to access your account. It expires shortly."),
            ("Registration verification", "Your registration verification code is 640285 to activate your new account."),
            ("Password reset code", "Your password reset code is 918304. Use it to choose a new password."),
            ("Code expiry notice", "Your login verification code is 374920 and expires in 5 minutes. Do not share this code."),
        )
        for subject, body in cases:
            with self.subTest(kind=subject):
                context = self._strict_review_context()
                self.assertEqual(self.route(
                    "non-spam", subject, body, security_context=context,
                ), "Primary")
                self.assertNotEqual(context.get("routing_reason_code"), "ROUTE_OTP_VERIFICATION_REVIEW")

    def test_otp_additional_sensitive_information_requests_are_review_when_not_confirmed_phishing(self):
        cases = (
            ("password", "Your verification code is 482910. The next step asks you to enter your password."),
            ("UPI PIN", "Your verification code is 593184. The transaction workflow requests your UPI PIN."),
            ("banking credentials", "Your verification code is 731602. The bank workflow asks you to submit online banking credentials."),
            ("recovery codes", "Your verification code is 205819. The account recovery workflow requests your recovery codes."),
            ("identity information", "Your verification code is 640285. The account workflow asks you to upload identity documents."),
            ("card security code", "Your verification code is 918304. The payment workflow requests your card security code."),
        )
        for kind, body in cases:
            with self.subTest(kind=kind):
                context = self._strict_review_context()
                self.assertEqual(self.route(
                    "non-spam", "Verification code required", body,
                    security_context=context,
                ), "Review")
                self.assertEqual(
                    context.get("routing_reason_code"),
                    "ROUTE_OTP_ADDITIONAL_SENSITIVE_INFORMATION",
                )

    def test_new_policy_routes_ordinary_otp_and_confirmed_threat_without_unclassified_fallback(self):
        otp_context = self._strict_review_context()
        self.assertEqual(self.route(
            "non-spam", "Verification code required",
            "Your verification code is 482910. The account workflow asks you to enter your password.",
            security_context=otp_context,
        ), "Review")
        self.assertEqual(
            otp_context.get("routing_reason_code"),
            "ROUTE_OTP_ADDITIONAL_SENSITIVE_INFORMATION",
        )

        cases = (
            ("non-spam", "Login verification code", "Your login code is 482910.", "legitimate", None, "Primary"),
            ("non-spam", "Protective code notice", "Your OTP is 482910. Never share your password.", "legitimate", None, "Primary"),
            ("spam", "Unsolicited offer", "Claim a reward now.", "legitimate", {
                "unsolicited_intent": True, "promotional_offer": True,
                "call_to_action": True, "bulk_distribution": True,
            }, "Spam"),
            ("non-spam", "Account notice", "Enter your password at the deceptive login page.", "phishing", None, "Phishing"),
        )
        for p2, subject, body, p3, spam_evidence, expected_tab in cases:
            with self.subTest(subject_type=subject):
                context = self._strict_review_context(p3_rules=(
                    [{"id": "POC3_R5", "reason": "synthetic confirmed threat"}]
                    if p3 == "phishing" else None
                ))
                self.assertEqual(self.route(
                    p2, subject, body, p3=p3, spam_evidence=spam_evidence,
                    security_context=context,
                ), expected_tab)

    def test_otp_sensitive_wording_in_warnings_or_education_is_not_a_request(self):
        examples = (
            "Your OTP is 482910. Never share your password or UPI PIN with anyone.",
            "Your verification code is 593184. We will never ask you to provide recovery codes.",
            "Security awareness training explains how attackers request passwords and OTPs.",
            "For example, phishing messages may ask users to enter banking credentials.",
        )
        for body in examples:
            with self.subTest(example_type="protective or educational language"):
                self.assertFalse(
                    security_analysis._has_affirmative_additional_sensitive_information_request(body)
                )

    def test_ordinary_otp_security_indicators_do_not_create_non_otp_review(self):
        cases = (
            {
                "urls": [{"destination": "http://signin.invalid/verify", "https": False,
                          "clickable": True, "indicators": ["URL does not use HTTPS"]}],
                "all_destinations_align": False,
            },
            {
                "sender_indicators": ["Reply-To domain differs from the From domain"],
            },
            {
                "authentication": {"spf": "pass", "dkim": "pass", "dmarc": "fail", "alignment": "mismatch"},
            },
        )
        for overrides in cases:
            with self.subTest(warning_type=tuple(overrides)):
                context = self._strict_review_context()
                context.update(overrides)
                self.assertEqual(self.route(
                    "non-spam", "Sign-in verification code",
                    "Your login code is 482910. Use it to complete sign in.",
                    security_context=context,
                ), "Primary")

    def test_authenticated_bank_and_sbi_transaction_notifications_route_primary(self):
        cases = (
            ("alerts@bank.example.test", "Bank transaction completed"),
            ("alerts@onlinesbi.sbi", "SBI transaction completed"),
        )
        for address, subject in cases:
            with self.subTest(sender_role="synthetic authenticated financial notifier"):
                domain = address.rsplit("@", 1)[1]
                context = self._strict_review_context()
                context.update({"sender_domain": domain, "sender_address": address})
                self.assertEqual(self.route(
                    "non-spam", subject,
                    "Your account was debited INR 850. Transaction reference TX-482910.",
                    security_context=context, sender_address=address,
                ), "Primary")

    def test_routine_delivered_otp_with_unknown_authentication_routes_primary(self):
        context = self._strict_review_context(authentication={
            "spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown",
        })
        result = security_analysis.classify_email({
            "poc2_result": {
                "prediction": "non-spam", "final_prediction": "non-spam",
                "spam_evidence": {
                    "unsolicited_intent": False, "promotional_offer": False,
                    "call_to_action": False, "bulk_distribution": False,
                },
            },
            "poc3_result": {"prediction": "legitimate", "decision_score": -0.2},
            "subject": "Sign-in verification code",
            "body": "Your login code is 219640. Do not share it.",
            "headers": {},
            "security_context": context,
        })
        self.assertEqual(result["classification"], "Safe")
        self.assertEqual(result["routing_reason_code"], "CLASSIFY_PRIMARY_ORDINARY_OTP")
        self.assertEqual(
            security_analysis.CLASSIFICATION_TO_INBOX_TAB[result["classification"]],
            "Primary",
        )

    def test_otp_mentions_without_authentication_purpose_keep_normal_routing(self):
        cases = [
            (
                "Security awareness discussion",
                "The training discussed OTP safety and why people should not share codes.",
                "Primary",
            ),
            (
                "Examination verification procedures",
                "The committee reviewed verification procedures for exam attendance.",
                "Primary",
            ),
            (
                "Weekly product newsletter",
                "This newsletter explains account verification features. Explore our new plans and shop now.",
                "Primary",
            ),
            (
                "Order receipt",
                "Your purchase is complete. Reference REF-OTP-4821. Amount INR 840.",
                "Primary",
            ),
            (
                "New sign-in notification",
                "A sign-in to your account was recorded today at 09:30 from a new device.",
                "Primary",
            ),
        ]
        for subject, body, expected in cases:
            with self.subTest(subject=subject):
                headers = ({"List-ID": "<weekly.example.test>", "Precedence": "list"}
                           if "newsletter" in subject.casefold() else None)
                self.assertEqual(self.route("non-spam", subject, body, headers=headers), expected)

    def test_negated_otp_and_secret_safety_notices_do_not_override_final_routing(self):
        safe_notices = (
            ("Your OTP is 482910. Do not share this code with anyone.", "Primary"),
            ("Your verification code was sent. Never share it with support staff.", "Primary"),
            # This protective sentence has no delivered code or other
            # independently established message purpose.
            ("The service will never request to share your OTP or password.", "Primary"),
        )
        for body, expected in safe_notices:
            with self.subTest(body=body):
                self.assertFalse(security_analysis._has_affirmative_credential_disclosure_request(body))
                rules = security_analysis._poc3_evidence_rules(
                    subject="Verification notice", body=body,
                    sender="notice@service.example", sender_domain="service.example",
                    urls=[], auth={"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"},
                    headers={},
                )
                rule_ids = {rule["id"] for rule in rules}
                context = self._strict_review_context(p3_rules=rules)
                context.update({
                    "credential_request": security_analysis._has_credential_disclosure_request(body),
                    "credential_request_affirmative": False,
                    "confirmed_credential_harvesting": False,
                    "confirmed_phishing_evidence": False,
                    "combined_classification": "Phishing" if "POC3_R4" in rule_ids else "Suspicious",
                })
                self.assertEqual(self.route(
                    "non-spam", "Verification notice", body,
                    p3="phishing" if "POC3_R4" in rule_ids else "legitimate",
                    security_context=context,
                ), expected)
                if "POC3_R4" in rule_ids:
                    self.assertIn("POC3_R4", {rule["id"] for rule in context["poc3_rules"]})

    def test_affirmative_code_request_and_deceptive_claim_remain_phishing(self):
        self.assertTrue(security_analysis._has_credential_disclosure_request(
            "Send us your OTP to claim your prize."
        ))
        self.assertTrue(security_analysis._is_direct_credential_handoff(
            "Please reply with your OTP."
        ))
        self.assertEqual(self.route(
            "non-spam", "Prize claim verification",
            "Send us your OTP to claim the cash prize.", p3="phishing",
            security_context={
                **self._strict_review_context(p3_rules=[{"id": "POC3_PRIZE_SCAM", "reason": "synthetic prize scam"}]),
                "combined_classification": "Phishing",
            },
        ), "Phishing")

    def test_contextual_threaded_correspondence_routes_primary(self):
        self.assertEqual(self.route(
            "review", "Re: project discussion",
            "Thanks for the document. Per our meeting, please review the agenda before next week.",
            headers={"In-Reply-To": "<synthetic-thread@example.test>"},
        ), "Primary")

    def test_corroborated_personal_and_work_content_routes_primary(self):
        cases = [
            (
                "Re: Saturday plans",
                "Thanks for your note. Shall we meet for lunch at noon on Saturday? Let me know what works.",
            ),
            (
                "Project handoff",
                "Per our meeting, attached is the project report. Please review the next steps before Friday.",
            ),
        ]
        for subject, body in cases:
            with self.subTest(subject=subject):
                self.assertEqual(self.route("non-spam", subject, body), "Primary")

    def test_natural_campaign_cues_require_multiple_independent_categories(self):
        self.assertEqual(self.route(
            "non-spam", "New seasonal collection",
            "Discover the new collection and save 20% on your next order. Browse the catalogue today.",
        ), "Primary")
        self.assertEqual(self.route(
            "review", "Weekly product update",
            "This weekly newsletter highlights new arrivals. Manage your preferences to choose updates.",
            headers={"List-ID": "<synthetic-updates.example.test>"},
        ), "Primary")
        self.assertEqual(self.route(
            "review", "A discount mentioned in a conversation",
            "I found one discount for the cafe we discussed; see you tomorrow.",
        ), 'Primary')

    def test_receipt_with_marketing_footer_keeps_transactional_priority(self):
        self.assertEqual(self.route(
            "non-spam", "Refund processed",
            "Your refund was processed. Refund reference RF-442901. Amount INR 760. "
            "Unsubscribe from other product updates.",
            headers={"List-Unsubscribe": "<https://example.test/u>"},
        ), "Primary")

    def test_generic_noreply_role_does_not_block_independently_evidenced_campaign(self):
        sender = "no-reply@example.test"
        headers = {
            "List-ID": "<weekly.example.test>",
            "List-Unsubscribe": "<https://example.test/u>",
            "Authentication-Results": (
                "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
                "dmarc=pass header.from=example.test"
            ),
        }
        self.assertEqual(self.route(
            "non-spam", "Weekly shopping newsletter",
            "This newsletter highlights a seasonal collection. Shop now and save 20%.",
            sender_address=sender, headers=headers,
        ), "Primary")

    def test_operational_sender_role_does_not_override_corroborated_receipt(self):
        sender = "alerts@example.test"
        headers = {
            "List-ID": "<account-updates.example.test>",
            "List-Unsubscribe": "<https://example.test/u>",
            "Authentication-Results": (
                "mx; spf=pass smtp.mailfrom=example.test; dkim=pass header.d=example.test; "
                "dmarc=pass header.from=example.test"
            ),
        }
        self.assertEqual(self.route(
            "non-spam", "Payment successful",
            "Your payment was successful. Reference PAY-883901. Amount INR 1,650. "
            "Manage preferences for optional product updates.",
            sender_address=sender, headers=headers,
        ), "Primary")

    def test_contextual_account_purpose_resolves_poc3_ml_only_prediction(self):
        context = self._ml_only_campaign_context()
        context["sender_address"] = "offers@example.test"
        self.assertEqual(self.route(
            "non-spam", "Routine account status", "Your account is active.",
            p3="phishing", sender_address="offers@example.test", security_context=context,
        ), "Primary")
        self.assertEqual(context["routing_reason_code"], 'CLASSIFY_PRIMARY_CONTEXTUAL_PURPOSE')

    def test_contextual_work_correspondence_resolves_poc3_ml_only_prediction(self):
        context = self._ml_only_campaign_context()
        self.assertEqual(self.route(
            "non-spam", "Project meeting notes",
            "Thanks for sharing the project notes from Tuesday's meeting. "
            "I will send the revised agenda tomorrow.",
            p3="phishing", security_context=context,
        ), "Primary")
        self.assertEqual(context["routing_reason_code"], 'CLASSIFY_PRIMARY_CONTEXTUAL_PURPOSE')

    def test_contextual_purpose_resolves_poc2_review_without_rewriting_poc2_evidence(self):
        spam_evidence = {
            "unsolicited_intent": False, "promotional_offer": False,
            "call_to_action": False, "bulk_distribution": False,
        }
        context = self._strict_review_context()
        original_evidence = dict(spam_evidence)
        self.assertEqual(self.route(
            "review", "Subscription status update",
            "Your service subscription is active for the current billing period. "
            "The next renewal date is 12 December.",
            p3="legitimate", spam_evidence=spam_evidence,
            security_context=context,
        ), "Primary")
        self.assertEqual(context["routing_reason_code"], 'CLASSIFY_PRIMARY_CONTEXTUAL_PURPOSE')
        self.assertEqual(spam_evidence, original_evidence)

    def test_contextual_purpose_does_not_clear_ml_only_prediction_with_unknown_auth(self):
        context = self._ml_only_campaign_context()
        context["authentication"] = {
            "spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown",
        }
        context["strict_authentication_alignment"] = False
        self.assertEqual(self.route(
            "non-spam", "Project meeting notes",
            "Thanks for sharing the project notes from Tuesday's meeting. "
            "I will send the revised agenda tomorrow.",
            p3="phishing", headers={}, security_context=context,
        ), 'Primary')

    def test_contextual_purpose_does_not_clear_poc3_rule_or_active_transaction_review(self):
        meeting_subject = "Project meeting notes"
        meeting_body = (
            "Thanks for sharing the project notes from Tuesday's meeting. "
            "I will send the revised agenda tomorrow."
        )
        rule_context = self._strict_review_context(
            p3_rules=[{"id": "POC3_R2", "reason": "synthetic destination mismatch"}],
        )
        rule_context["sender_indicators"] = [
            "Reply-To domain differs from the From domain",
        ]
        self.assertEqual(self.route(
            "non-spam", meeting_subject, meeting_body,
            security_context=rule_context,
        ), 'Primary')
        transaction_context = self._strict_review_context(transaction_review=True)
        self.assertEqual(self.route(
            "non-spam", meeting_subject, meeting_body,
            security_context=transaction_context,
        ), "Primary")

    def test_contextual_rule_requires_a_corroborated_purpose_and_complete_poc2_evidence(self):
        context = self._strict_review_context()
        self.assertEqual(self.route(
            "review", "Short update", "Please see the information below.",
            spam_evidence={}, security_context=context,
        ), 'Primary')

    def test_poc3_ml_campaign_with_bulk_but_not_unsolicited_evidence_routes_promotions(self):
        context = self._ml_only_campaign_context()
        self.assertEqual(self.route(
            "non-spam", "Weekly reading roundup",
            "This weekly digest includes new articles and reader picks. Explore membership offers. "
            "Save 25% on annual membership. Upgrade now to redeem the deal.",
            headers={"List-ID": "<weekly.example.test>", "X-Campaign-ID": "synthetic"},
            p3="phishing", security_context=context,
            spam_evidence={
                "unsolicited_intent": False, "promotional_offer": True,
                "call_to_action": True, "bulk_distribution": True,
            },
        ), "Primary")

    def test_missing_authentication_alone_does_not_force_review(self):
        context = self._strict_review_context(
            authentication={"spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown"},
        )
        context["combined_classification"] = "Legitimate"
        self.assertEqual(self.route(
            "non-spam", "Team update", "Thanks for the update. I will send the draft tomorrow.",
            headers={}, security_context=context,
        ), "Primary")

    def test_campaign_header_footer_without_offer_wording_can_route_safe(self):
        context = self._strict_review_context()
        self.assertEqual(self.route(
            "non-spam", "Account notice", "Manage preferences for service notifications.",
            headers={"List-ID": "<service-updates.example.test>",
                     "List-Unsubscribe": "<https://example.test/unsubscribe>"},
            security_context=context,
        ), "Primary")
        self.assertEqual(
            context.get("routing_reason_code"), 'CLASSIFY_PRIMARY_DEFAULT',
        )

    def test_r2_and_destination_difference_are_one_weak_signal_not_two(self):
        context = self._external_https_context(
            "https://outside.example.org/page",
            p3_rules=[{"id": "POC3_R2", "reason": "action link differs"}],
        )
        self.assertEqual(self.route(
            "non-spam", "Project discussion",
            "Thanks for the call. I will send the draft tomorrow. The project page is linked here.",
            security_context=context,
        ), "Primary")

    def test_unverified_financial_action_to_external_domain_remains_review(self):
        context = self._external_https_context(
            "https://outside.example.org/session",
            p3_rules=[{"id": "POC3_R2", "reason": "action destination differs"}],
        )
        self.assertEqual(self.route(
            "non-spam", "UPI transaction pending",
            "Your UPI transaction is pending. Review the details at https://outside.example.org/session.",
            security_context=context,
        ), 'Primary')
        self.assertEqual(context.get("routing_reason_code"), "CLASSIFY_PRIMARY_DEFAULT")

    def test_verified_transaction_with_clean_external_https_action_routes_primary(self):
        context = self._external_https_context(
            "https://payments.example.org/transaction/status",
            p3_rules=[{"id": "POC3_R2", "reason": "destination domain differs"}],
        )
        result = self.route(
            "non-spam", "Bank transaction completed",
            "Your account was debited INR 850. Transaction reference TX-482910. "
            "Review the transaction status at the secure link.",
            security_context=context,
        )
        self.assertEqual(result, "Primary")
        self.assertEqual(context.get("routing_reason_code"), 'CLASSIFY_PRIMARY_FINANCIAL_CONTEXT')

    def test_verified_transaction_external_action_clearance_keeps_independent_warnings_blocking(self):
        cases = (
            (
                "authentication failure",
                self._external_https_context(
                    "https://payments.example.org/transaction/status",
                    p3_rules=[{"id": "POC3_R2"}],
                    authentication={"spf": "fail", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"},
                ),
                "legitimate",
                "non-spam",
                "Your account was debited INR 850. Transaction reference TX-482910. Review the transaction status.",
            ),
            (
                "structural URL warning",
                self._external_https_context(
                    "http://payments.example.org/transaction/status",
                    indicators=["URL does not use HTTPS"],
                    p3_rules=[{"id": "POC3_R2"}],
                ),
                "legitimate",
                "non-spam",
                "Your account was debited INR 850. Transaction reference TX-482910. Review the transaction status.",
            ),
            (
                "additional POC3 sender rule",
                self._external_https_context(
                    "https://payments.example.org/transaction/status",
                    p3_rules=[{"id": "POC3_R2"}, {"id": "POC3_R3"}],
                ),
                "legitimate",
                "non-spam",
                "Your account was debited INR 850. Transaction reference TX-482910. Review the transaction status.",
            ),
            (
                "credential request",
                self._external_https_context(
                    "https://payments.example.org/transaction/status",
                    p3_rules=[{"id": "POC3_R2"}],
                ),
                "legitimate",
                "non-spam",
                "Your account was debited INR 850. Transaction reference TX-482910. "
                "Review the transaction status and enter your password.",
            ),
            (
                "unresolved transaction purpose",
                self._external_https_context(
                    "https://payments.example.org/session",
                    p3_rules=[{"id": "POC3_R2"}],
                ),
                "legitimate",
                "non-spam",
                "Review your bank account information at the secure link.",
            ),
        )
        for label, context, p3, p2, body in cases:
            with self.subTest(warning=label):
                if label == "credential request":
                    context["credential_request"] = True
                result = self.route(
                    p2, "Bank transaction notification", body,
                    p3=p3, security_context=context,
                )
                self.assertEqual(result, 'Primary')

    def test_confirmed_phishing_precedes_transaction_and_p2_spam_cues(self):
        confirmed_phishing = self._external_https_context(
            "https://payments.example.org/transaction/status",
            p3_rules=[{"id": "POC3_R5", "reason": "confirmed deceptive destination"}],
        )
        self.assertEqual(self.route(
            "non-spam", "Bank transaction completed",
            "Your account was debited INR 850. Transaction reference TX-482910. Review the transaction.",
            p3="phishing", security_context=confirmed_phishing,
        ), "Phishing")

        spam_evidence = {
            "unsolicited_intent": True, "promotional_offer": True,
            "call_to_action": True, "bulk_distribution": True,
        }
        self.assertEqual(self.route(
            "spam", "Bank transaction completed",
            "Your account was debited INR 850. Transaction reference TX-482910. Review the transaction.",
            p3="legitimate", spam_evidence=spam_evidence,
            security_context=self._strict_review_context(),
        ), "Primary")

    def test_financial_action_with_purpose_gap_but_no_destination_conflict_is_not_a_security_warning(self):
        context = self._strict_review_context(urls=[{
            "destination": "https://bank.example.test/details",
            "domain": "bank.example.test",
            "https": True,
            "clickable": True,
            "indicators": [],
        }])
        result = security_analysis.classify_email({
            "poc2_result": {
                "prediction": "non-spam", "final_prediction": "non-spam",
                "spam_evidence": {
                    "unsolicited_intent": False, "promotional_offer": False,
                    "call_to_action": False, "bulk_distribution": False,
                },
            },
            "poc3_result": {"prediction": "legitimate", "decision_score": -0.2},
            "subject": "Bank account details",
            "body": "Review your information at https://bank.example.test/details.",
            "security_context": context,
        })
        self.assertEqual(result["classification"], 'Safe')
        self.assertEqual(result["routing_reason_code"], "CLASSIFY_PRIMARY_DEFAULT")
        self.assertEqual(
            security_analysis.CLASSIFICATION_TO_INBOX_TAB[result["classification"]],
            "Primary",
        )


    def test_new_policy_routes_contextual_purposes_through_the_central_chain(self):
        cases = (
            ("bank", "Bank transaction alert", "Your account was debited with INR 1200. Transaction reference TXN-1234."),
            ("payment", "Payment successful", "Payment was successful. Receipt reference PAY-47321."),
            ("shopping", "Order confirmation", "Your order was confirmed. Order number ORD-4831."),
            ("delivery", "Shipment update", "Your parcel was dispatched. Tracking number SHIP-4812."),
            ("booking", "Booking confirmed", "Your booking is confirmed. PNR AB1234; departure is 12 May 2027."),
            ("academic", "Exam schedule available", "The examination is scheduled on 12 May 2027 in room 14."),
            ("work", "Project meeting invitation", "Please review the project agenda before our scheduled meeting."),
            ("personal", "Family update", "Thank you for your message. I hope everyone is doing well."),
            ("account service", "Subscription renewed", "Your subscription renewal was successful. Billing period begins today."),
        )
        for kind, subject, body in cases:
            with self.subTest(purpose=kind):
                result = self.route(
                    "review", subject, body,
                    security_context=self._strict_review_context(),
                )
                self.assertEqual(result, "Primary")

    def test_new_policy_uses_campaign_context_without_independent_review_branch(self):
        context = self._strict_review_context()
        context["sender_address"] = "sender@example.test"
        self.assertEqual(self.route(
            "review", "Weekly newsletter: 20% off",
            "This newsletter includes a seasonal sale. Claim the offer and shop now. Unsubscribe.",
            headers={"List-Unsubscribe": "<https://example.test/unsubscribe>"},
            security_context=context,
        ), "Primary")

        for headers, body, auth in (
            ({}, "This newsletter includes a seasonal sale. Claim the offer and shop now. Unsubscribe.", None),
            ({"List-Unsubscribe": "<https://example.test/unsubscribe>"}, "A newsletter with a sale. Shop now.", None),
            ({"List-Unsubscribe": "<https://example.test/unsubscribe>"},
             "This newsletter includes a seasonal sale. Claim the offer and shop now. Unsubscribe.",
             {"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "mismatch"}),
        ):
            with self.subTest(headers=bool(headers), auth=auth):
                context = self._strict_review_context(authentication=auth)
                self.assertEqual(self.route(
                    "non-spam", "Weekly newsletter: 20% off", body,
                    headers=headers, security_context=context,
                ), "Primary")

    def test_new_policy_keeps_ml_only_prediction_as_evidence_not_a_verdict(self):
        context = self._strict_review_context()
        self.assertEqual(self.route(
            "review", "Order confirmation",
            "Your order was confirmed. Order number ORD-4831.",
            p3="phishing", security_context=context,
        ), "Primary")

    def test_new_policy_keeps_confirmed_threat_ahead_of_legitimate_purpose(self):
        context = self._strict_review_context()
        context["confirmed_phishing_evidence"] = True
        self.assertEqual(self.route(
            "non-spam", "Order confirmation",
            "Your order was confirmed. Order number ORD-4831.",
            security_context=context,
        ), "Phishing")

    def test_new_policy_routes_only_affirmative_sensitive_otp_request_to_retained_rule(self):
        context = self._strict_review_context()
        self.assertEqual(self.route(
            "review", "Verification code",
            "Your verification code is 483921. Enter your UPI PIN to continue.",
            security_context=context,
        ), "Review")
        self.assertEqual(context["routing_reason_code"], "ROUTE_OTP_ADDITIONAL_SENSITIVE_INFORMATION")
        self.assertEqual(self.route(
            "review", "Verification code",
            "Your verification code is 483921. Never share your password or PIN.",
            security_context=self._strict_review_context(),
        ), "Primary")

    def test_new_policy_keeps_security_warnings_as_evidence_without_extra_review_rule(self):
        context = self._strict_review_context(urls=[{
            "destination": "http://signin.invalid/verify", "https": False,
            "clickable": True, "indicators": ["URL does not use HTTPS"],
        }])
        self.assertEqual(self.route(
            "non-spam", "Payment successful",
            "Payment was successful. Receipt reference PAY-47321.",
            security_context=context,
        ), "Primary")

    def test_brand_independent_promotional_context_recognizes_requested_services(self):
        cases = (
            (
                "Adobe",
                "Limited-time offer on creative tools",
                "Explore the special offer on the creative plan and manage email preferences.",
            ),
            (
                "Google Gemini",
                "New feature announcement",
                "A new feature is now available. Read the product update and learn more.",
            ),
            (
                "Weverse",
                "Members-only shopping offer",
                "Members-only offers include new arrivals. Browse the shop and manage preferences.",
            ),
            (
                "Spotify",
                "Premium plan offer",
                "The premium plan offer includes monthly pricing. Explore plans and manage preferences.",
            ),
            (
                "Scribd",
                "Weekly reading recommendations",
                "Explore this week's reading recommendations and manage email preferences.",
            ),
            (
                "ChatGPT",
                "New feature announcement",
                "A new feature is now available. Read the product update and learn more.",
            ),
        )
        for service, subject, body in cases:
            with self.subTest(service=service):
                context = self._strict_review_context()
                result = self.route(
                    "non-spam", subject, f"{service}. {body}",
                    security_context=context,
                )
                self.assertEqual(result, "Primary")
                self.assertNotIn(context["routing_reason_code"], {
                    "CLASSIFY_PRIMARY_LEGITIMATE_PROMOTION",
                    "CLASSIFY_PRIMARY_CORROBORATED_CAMPAIGN",
                })

    def test_subscription_offer_needs_authentication_campaign_or_consent_support(self):
        body = "The premium plan offer includes monthly pricing. Explore plans."
        verified_context = self._strict_review_context()
        self.assertEqual(self.route(
            "non-spam", "Premium plan offer", body,
            security_context=verified_context,
        ), "Primary")
        self.assertEqual(
            verified_context["routing_reason_code"],
            "CLASSIFY_PRIMARY_DEFAULT",
        )

        unknown_auth = self._strict_review_context(authentication={
            "spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown",
        })
        self.assertEqual(self.route(
            "non-spam", "Premium plan offer", body,
            security_context=unknown_auth,
        ), "Primary")
        self.assertEqual(unknown_auth["routing_reason_code"], "CLASSIFY_PRIMARY_DEFAULT")

        campaign_headers = {
            "List-ID": "<weekly.example.test>",
            "List-Unsubscribe": "<https://example.test/unsubscribe>",
        }
        corroborated_campaign = self._strict_review_context(authentication={
            "spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown",
        })
        self.assertEqual(self.route(
            "non-spam", "Premium plan offer", body + " Unsubscribe.",
            headers=campaign_headers, security_context=corroborated_campaign,
        ), "Primary")
        self.assertEqual(
            corroborated_campaign["routing_reason_code"],
            "CLASSIFY_PRIMARY_CORROBORATED_CAMPAIGN",
        )

    def test_poc2_promotional_uncertainty_is_not_cleared_by_aligned_authentication(self):
        # A concrete sender identity warning supplies independent risk evidence;
        # authentication passing by itself must not clear consent uncertainty.
        context = self._strict_review_context()
        context["sender_indicators"] = [
            "sender identity differs from the claimed organization"
        ]
        self.assertEqual(self.route(
            "review", "Limited-time premium plan offer",
            "Upgrade today to receive a discount on the premium service.",
            p3="phishing", rule_code="PROMOTIONAL_UNCERTAIN",
            spam_evidence={
                "unsolicited_intent": False, "promotional_offer": True,
                "call_to_action": True, "bulk_distribution": False,
                "verified_brand_sender": False,
                "recipient_subscription_status": "unknown",
            },
            security_context=context,
        ), "Review")
        self.assertEqual(
            context["routing_reason_code"],
            "ROUTE_POC2_PROMOTIONAL_UNCERTAINTY",
        )

    def test_unknown_consent_promotion_with_offer_and_cta_routes_to_review(self):
        context = self._strict_review_context()
        self.assertEqual(self.route(
            "review", "Limited-time premium plan offer",
            "Upgrade today to receive a discount on the premium service.",
            p3="legitimate", rule_code="PROMOTIONAL_UNCERTAIN",
            spam_evidence={
                "unsolicited_intent": False, "promotional_offer": True,
                "call_to_action": True, "bulk_distribution": False,
                "verified_brand_sender": False,
                "recipient_subscription_status": "unknown",
            },
            security_context=context,
        ), "Review")
        self.assertEqual(context["routing_reason_code"], "ROUTE_POC2_PROMOTIONAL_UNCERTAINTY")

    def test_promotional_uncertainty_requires_offer_and_affirmative_cta(self):
        context = self._strict_review_context()
        result = self.route(
            "review", "Prize announcement",
            "A prize is available to claim.",
            rule_code="PROMOTIONAL_UNCERTAIN",
            spam_evidence={
                "unsolicited_intent": False, "promotional_offer": True,
                "call_to_action": False, "bulk_distribution": False,
                "verified_brand_sender": False,
                "recipient_subscription_status": "unknown",
            },
            security_context=context,
        )
        self.assertEqual(result, "Primary")
        self.assertEqual(context["routing_reason_code"], "CLASSIFY_PRIMARY_DEFAULT")

    def test_authenticated_campaign_is_not_routed_to_review(self):
        context = self._strict_review_context()
        headers = {
            "List-ID": "<campaign.example.test>",
            "List-Unsubscribe": "<https://example.test/unsubscribe>",
        }
        result = self.route(
            "review", "A subscriber offer",
            "As a subscriber, explore the premium offer and upgrade your service today. Unsubscribe.",
            headers=headers, rule_code="PROMOTIONAL_UNCERTAIN",
            spam_evidence={
                "unsolicited_intent": False, "promotional_offer": True,
                "call_to_action": True, "bulk_distribution": False,
                "verified_brand_sender": False,
                "recipient_subscription_status": "unknown",
            },
            security_context=context,
        )
        self.assertEqual(result, "Primary")
        self.assertEqual(context["routing_reason_code"], "CLASSIFY_PRIMARY_CORROBORATED_CAMPAIGN")

    def test_transactional_message_with_incidental_promo_evidence_stays_primary(self):
        context = self._strict_review_context()
        self.assertEqual(self.route(
            "review", "Order confirmation",
            "Your order was confirmed. The payment was received. Thank you.",
            rule_code="PROMOTIONAL_UNCERTAIN",
            spam_evidence={
                "unsolicited_intent": False, "promotional_offer": True,
                "call_to_action": True, "bulk_distribution": False,
                "verified_brand_sender": False,
                "recipient_subscription_status": "unknown",
            },
            security_context=context,
        ), "Primary")
        self.assertNotEqual(
            context["routing_reason_code"], "ROUTE_POC2_PROMOTIONAL_UNCERTAINTY"
        )

        structured_context = self._strict_review_context()
        self.assertEqual(self.route(
            "review", "Order 20412 confirmed",
            "Thank you for your order. Your order summary is below.",
            rule_code="PROMOTIONAL_UNCERTAIN",
            spam_evidence={
                "unsolicited_intent": False, "promotional_offer": True,
                "call_to_action": True, "bulk_distribution": False,
                "verified_brand_sender": False,
                "recipient_subscription_status": "unknown",
            },
            security_context=structured_context,
        ), "Primary")
        self.assertNotEqual(
            structured_context["routing_reason_code"], "ROUTE_POC2_PROMOTIONAL_UNCERTAINTY"
        )

    def test_verified_subscribed_promotion_remains_safe(self):
        context = self._strict_review_context()
        self.assertEqual(self.route(
            "review", "Premium plan offer for subscribers",
            "As a current subscriber, upgrade your service plan to receive the offer.",
            rule_code="PROMOTIONAL_UNCERTAIN",
            spam_evidence={
                "unsolicited_intent": False, "promotional_offer": True,
                "call_to_action": True, "bulk_distribution": False,
                "verified_brand_sender": True,
                "recipient_subscription_status": "subscribed",
            },
            security_context=context,
        ), "Primary")
        self.assertEqual(
            context["routing_reason_code"],
            "CLASSIFY_PRIMARY_LEGITIMATE_PROMOTION",
        )

    def test_ordinary_otp_stays_safe_when_poc2_promotion_is_uncertain(self):
        context = self._strict_review_context()
        result = self.route(
            "review", "Your sign-in verification code",
            "Your sign-in verification code is 482913. Use it to access your account.",
            rule_code="PROMOTIONAL_UNCERTAIN",
            spam_evidence={
                "unsolicited_intent": False, "promotional_offer": True,
                "call_to_action": True, "bulk_distribution": False,
                "verified_brand_sender": False,
                "recipient_subscription_status": "unknown",
            },
            security_context=context,
        )
        self.assertEqual(result, "Primary")
        self.assertEqual(context["routing_reason_code"], "CLASSIFY_PRIMARY_ORDINARY_OTP")

    def test_subscriber_claim_with_aligned_sender_authentication_remains_safe(self):
        context = self._strict_review_context()
        self.assertEqual(self.route(
            "review", "Subscriber offer",
            "As a subscriber, enjoy this promotional offer and upgrade your service today.",
            rule_code="PROMOTIONAL_UNCERTAIN",
            spam_evidence={
                "unsolicited_intent": False, "promotional_offer": True,
                "call_to_action": True, "bulk_distribution": False,
                "verified_brand_sender": False,
                "recipient_subscription_status": "unknown",
            },
            security_context=context,
        ), "Primary")
        self.assertEqual(
            context["routing_reason_code"],
            "CLASSIFY_PRIMARY_CORROBORATED_CAMPAIGN",
        )

    def test_campaign_footer_or_header_alone_does_not_establish_legitimate_promotion(self):
        cases = (
            ({"List-Unsubscribe": "<https://example.test/unsubscribe>"}, "Manage email preferences."),
            ({"List-ID": "<weekly.example.test>"}, "Explore account preferences."),
        )
        for headers, body in cases:
            with self.subTest(header=bool(headers)):
                context = self._strict_review_context(authentication={
                    "spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown",
                })
                self.assertEqual(self.route(
                    "non-spam", "Account update", body,
                    headers=headers, security_context=context,
                ), "Primary")
                self.assertEqual(context["routing_reason_code"], "CLASSIFY_PRIMARY_DEFAULT")

    def test_registration_service_and_routine_subscription_events_are_primary(self):
        cases = (
            (
                "Driver registration reminder",
                "Complete your driver registration. Your application reference is APP-482910.",
                "CLASSIFY_PRIMARY_LEGITIMATE_SERVICE",
            ),
            (
                "Subscription renewal notice",
                "Your subscription renewal was processed for billing period 01/2027.",
                "CLASSIFY_PRIMARY_LEGITIMATE_SERVICE",
            ),
        )
        for subject, body, expected_reason in cases:
            with self.subTest(service_event=subject):
                context = self._strict_review_context()
                self.assertEqual(self.route(
                    "non-spam", subject, body, security_context=context,
                ), "Primary")
                self.assertEqual(context["routing_reason_code"], expected_reason)

    def test_airtel_receipt_and_canara_transaction_with_ml_only_phishing_are_primary(self):
        cases = (
            (
                "Airtel payment receipt",
                "Your payment was successful. Receipt reference PAY-482910. Amount INR 850.",
                "CLASSIFY_PRIMARY_FINANCIAL_CONTEXT",
            ),
            (
                "Canara Bank transaction notification",
                "Your account was debited INR 850. Transaction reference TXN-482910.",
                "CLASSIFY_PRIMARY_FINANCIAL_CONTEXT",
            ),
        )
        for subject, body, expected_reason in cases:
            with self.subTest(transaction=subject):
                context = self._strict_review_context()
                result = self.route(
                    "non-spam", subject, body, p3="phishing",
                    security_context=context,
                )
                self.assertEqual(result, "Primary")
                self.assertEqual(context["routing_reason_code"], expected_reason)

    def test_service_context_does_not_override_confirmed_phishing_or_bulk_spam(self):
        phishing_context = self._strict_review_context(p3_rules=[{
            "id": "POC3_BRAND_IMPERSONATION", "reason": "synthetic confirmed impersonation",
        }])
        self.assertEqual(self.route(
            "non-spam", "Free iPhone giveaway for subscribers",
            "Claim the prize through the linked page and enter your password.",
            p3="phishing", security_context=phishing_context,
        ), "Phishing")

        # An ML prediction by itself, even with giveaway wording, is not confirmed phishing.
        weak_context = self._strict_review_context()
        self.assertEqual(self.route(
            "non-spam", "Free giveaway discussed in security training",
            "The training explained how fake giveaways work. No prize is offered.",
            p3="phishing", security_context=weak_context,
        ), "Primary")

        spam_context = self._strict_review_context()
        spam_evidence = {
            "unsolicited_intent": True, "promotional_offer": True,
            "call_to_action": True, "bulk_distribution": True,
        }
        self.assertEqual(self.route(
            "spam", "Unrequested bulk advertisement",
            "You did not request this bulk advertising. Limited-time discount; shop now.",
            headers={"List-ID": "<bulk.example.test>", "Precedence": "bulk"},
            spam_evidence=spam_evidence, security_context=spam_context,
        ), "Spam")

    def test_subscribed_campaign_is_primary_even_with_complete_poc2_spam_evidence(self):
        context = self._strict_review_context()
        self.assertEqual(self.route(
            "spam", "Weekly subscriber offer",
            "As a subscriber, you opted in to this weekly newsletter. Claim the offer and shop now.",
            headers={"List-ID": "<weekly.example.test>", "Precedence": "bulk"},
            spam_evidence={
                "unsolicited_intent": True, "promotional_offer": True,
                "call_to_action": True, "bulk_distribution": True,
            },
            security_context=context,
        ), "Primary")

    def test_protective_otp_shipping_and_sensitive_otp_priority_remain(self):
        delivery_context = self._strict_review_context()
        self.assertEqual(self.route(
            "non-spam", "Delivery handover code",
            "Your parcel is out for delivery. Your OTP is 482910. Never share your OTP by phone or email.",
            security_context=delivery_context,
        ), "Primary")

        review_context = self._strict_review_context()
        self.assertEqual(self.route(
            "non-spam", "Verification code required",
            "Your verification code is 482910. Enter your UPI PIN to continue.",
            security_context=review_context,
        ), "Review")
        self.assertEqual(
            review_context["routing_reason_code"],
            "ROUTE_OTP_ADDITIONAL_SENSITIVE_INFORMATION",
        )

        phishing_context = self._strict_review_context()
        self.assertEqual(self.route(
            "non-spam", "Unusual sign-in detected",
            "Reply with your OTP or your account will be suspended.",
            p3="phishing", security_context=phishing_context,
        ), "Phishing")

    def test_new_policy_does_not_use_display_name_or_bank_name_alone(self):
        self.assertEqual(self.route(
            "non-spam", "SBI", "Important update.",
            sender_address="State Bank of India <sender@example.test>",
            security_context=self._strict_review_context(),
        ), "Primary")


class POC3EvidenceRuleTests(unittest.TestCase):
    def _rules(self, *, subject="", body="", sender="noreply@example.com", urls=None, auth=None, headers=None, display_name=""):
        return security_analysis._poc3_evidence_rules(
            subject=subject, body=body, sender=sender,
            sender_domain=security_analysis._domain(sender), urls=urls or [],
            auth=auth or {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown"},
            headers=headers or {}, display_name=display_name,
        )

    def test_r1_requires_all_authentication_and_aligned_destination(self):
        auth = {"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"}
        headers = {"Authentication-Results": (
            "mx; spf=pass smtp.mailfrom=mail.example.com; "
            "dkim=pass header.d=example.com; dmarc=pass header.from=example.com"
        )}
        urls = [{"domain": "links.example.com", "clickable": True}]
        self.assertIn("POC3_R1", {rule["id"] for rule in self._rules(
            subject="Notice", body="Read the details", urls=urls, auth=auth, headers=headers
        )})
        self.assertNotIn("POC3_R1", {rule["id"] for rule in self._rules(
            subject="Notice", body="Read the details", urls=[{"domain": "unrelated.test", "clickable": True}],
            auth=auth, headers=headers
        )})

    def test_r2_records_action_link_domain_mismatch_without_auto_verdict(self):
        rules = self._rules(subject="Verify your account",
                            body="Please verify your account using https://tracker.invalid/verify.",
                            urls=[{"domain": "tracker.invalid", "destination": "https://tracker.invalid/verify",
                                   "clickable": True}])
        r2 = next(rule for rule in rules if rule["id"] == "POC3_R2")
        self.assertIn("tracker.invalid", r2["reason"])
        self.assertIn("recipient-directed action link", r2["reason"].casefold())
        self.assertNotIn("POC3_R2", {rule["id"] for rule in self._rules(
            subject="Verify your account", body="Please update your account. "
            "This email has been checked for viruses: https://outside.invalid/footer.",
            urls=[{"domain": "outside.invalid", "destination": "https://outside.invalid/footer",
                   "clickable": True, "display_text": "https://outside.invalid/footer"}],
        )})
        self.assertNotIn("POC3_R2", {rule["id"] for rule in self._rules(
            subject="Please verify your account",
            body="Please verify your account using https://update/verify.",
            urls=[{"domain": "update", "destination": "https://update/verify", "clickable": True}],
        )})
        self.assertNotIn("POC3_R2", {rule["id"] for rule in self._rules(
            subject="Please verify your account",
            body="Please verify your account. Privacy policy: https://outside.invalid/privacy.",
            urls=[{"domain": "outside.invalid", "destination": "https://outside.invalid/privacy",
                   "clickable": True, "display_text": "Privacy policy"}],
        )})

    def test_r2_compares_embedded_tracking_destinations_not_wrapper_hosts(self):
        body = "Please visit your account using this link: Continue"
        def ids(destination, domain):
            return {rule["id"] for rule in self._rules(
                subject="Account update", body=body, sender="notices@sender.example",
                urls=[{"domain": domain, "destination": destination, "clickable": True,
                       "display_text": "Continue"}],
            )}

        same_org = "https://tracking.example/click?url=https%3A%2F%2Fsender.example%2Faccount"
        other_org = "https://tracking.example/click?url=https%3A%2F%2Foutside.example%2Faccount"
        self.assertNotIn("POC3_R2", ids(same_org, "tracking.example"))
        self.assertIn("POC3_R2", ids(other_org, "tracking.example"))
        self.assertNotIn("POC3_R2", ids("https://tracking.example/track/click/opaque", "tracking.example"))

    def test_r2_decodes_base64_url_payload_without_network_access(self):
        import base64
        payload = base64.urlsafe_b64encode(
            b'{"url":"https://sender.example/account/settings"}'
        ).decode().rstrip("=")
        item = {"destination": f"https://tracking.example/track/click?p={payload}",
                "domain": "tracking.example", "display_text": "Continue"}
        self.assertEqual(security_analysis._r2_destination_domains(item), ["sender.example"])

    def test_r2_associates_numbered_action_reference_with_footer_destination(self):
        body = (
            "Your mailbox is scheduled for closure. If this was not requested, "
            "click CANCEL REQUEST[1] to stop it. Please do not reply. "
            "Links: [1] http://outside.example/stop"
        )
        item = {
            "destination": "http://outside.example/stop",
            "domain": "outside.example",
            "clickable": True,
            "display_text": "http://outside.example/stop",
        }
        self.assertTrue(security_analysis._r2_link_action_context(item, body))
        rules = self._rules(
            subject="Mailbox status notice", body=body,
            sender="notifications@sender.example", urls=[item],
        )
        self.assertIn("POC3_R2", {rule["id"] for rule in rules})

    def test_r2_does_not_associate_unrelated_numbered_footer_link(self):
        body = (
            "Please verify your account using the secure form. "
            "Please do not reply. Privacy policy: [1] https://outside.example/privacy"
        )
        item = {
            "destination": "https://outside.example/privacy",
            "domain": "outside.example",
            "clickable": True,
            "display_text": "https://outside.example/privacy",
        }
        self.assertFalse(security_analysis._r2_link_action_context(item, body))

    def test_r5_confirms_link_impersonation_only_with_authentication_conflict(self):
        rules = self._rules(
            subject="Bank account review", body="Please review your account at https://unrelated.example/security.",
            sender="alerts@sender.example", urls=[{"domain": "unrelated.example",
                "destination": "https://unrelated.example/security", "clickable": True}],
            auth={"spf": "fail", "dkim": "fail", "dmarc": "fail", "alignment": "mismatch"},
        )
        self.assertIn("POC3_R2", {rule["id"] for rule in rules})
        self.assertIn("POC3_R5", {rule["id"] for rule in rules})

    def test_r2_third_party_link_without_authentication_conflict_is_not_confirmed(self):
        rules = self._rules(
            subject="Bank account review", body="Please review your account at https://processor.example/status.",
            sender="alerts@sender.example", urls=[{"domain": "processor.example",
                "destination": "https://processor.example/status", "clickable": True}],
            auth={"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"},
        )
        self.assertIn("POC3_R2", {rule["id"] for rule in rules})
        self.assertNotIn("POC3_R5", {rule["id"] for rule in rules})

    def test_r3_requires_public_webmail_and_institutional_action_context(self):
        ids = {rule["id"] for rule in self._rules(
            sender="Alex Doe <alex.doe@gmail.com>",
            subject="University account security verification",
            body="Please verify your account activity.",
        )}
        self.assertIn("POC3_R3", ids)
        for sender in (
            "notifications@example.com",
            "No Reply <no-reply@company.example>",
            "Jane Doe <jane.doe@university.example>",
        ):
            self.assertNotIn("POC3_R3", {rule["id"] for rule in self._rules(
                sender=sender,
                subject="University account security verification",
                body="Please verify your account activity.",
            )})

    def test_r3_ignores_names_and_sender_local_part_shape(self):
        for sender in (
            "Company Notice <service.alerts@company.example>",
            "Alex Doe <alex.doe@company.example>",
        ):
            with self.subTest(sender=sender):
                self.assertNotIn("POC3_R3", {rule["id"] for rule in self._rules(
                    sender=sender,
                    subject="Bank account security verification",
                    body="Please verify your account activity.",
                )})
        self.assertIn("POC3_R3", {rule["id"] for rule in self._rules(
            sender="No Reply <no-reply@gmail.com>",
            subject="Bank account security verification",
            body="Please verify your account activity.",
        )})

    def test_r3_does_not_use_a_display_name_match_as_impersonation_evidence(self):
        self.assertNotIn("POC3_R3", {rule["id"] for rule in self._rules(
            sender="jane.doe@university.example", display_name="Jane Doe",
            subject="Bank account security verification",
            body="Please verify this account.",
        )})

    def test_r4_detects_credentials_but_ignores_safety_and_quoted_examples(self):
        direct = self._rules(body="Please reply with your OTP or PIN.", subject="Account notice")
        self.assertIn("POC3_R4", {rule["id"] for rule in direct})
        self.assertFalse(security_analysis._has_credential_disclosure_request(
            "Never share your password. Attackers may ask you to share your OTP.\n> Send us your PIN."
        ))
        self.assertTrue(security_analysis._has_credential_disclosure_request(
            "Please send us your CVV to restore access."
        ))
        phone_rules = self._rules(
            sender="Alex Doe <alex.doe@gmail.com>",
            subject="Urgent account access",
            body="Call +1 555 123 4567 immediately to unblock your account.",
        )
        self.assertNotIn("POC3_R4", {rule["id"] for rule in phone_rules})
        auth_conflict_rules = self._rules(
            sender="Alex Doe <alex.doe@gmail.com>",
            subject="Account blocked, verify immediately",
            body="Call +1 555 123 4567 immediately to unblock your account.",
            auth={"spf": "fail", "dkim": "pass", "dmarc": "fail", "alignment": "mismatch"},
        )
        self.assertIn("POC3_FAKE_SECURITY_ALERT", {rule["id"] for rule in auth_conflict_rules})

    def test_r4_protective_credential_warning_is_not_a_disclosure_request(self):
        warning = (
            "For your protection, never share phone number, bank account details, "
            "card number, CVV or OTP by phone or email. This is a delivery notice."
        )
        self.assertFalse(
            security_analysis._has_affirmative_credential_disclosure_request(warning)
        )
        self.assertEqual(security_analysis._credential_disclosure_evidence(warning), "")
        self.assertFalse(security_analysis._is_direct_credential_handoff(warning))

        # A warning plus an independently suspicious destination used to let
        # the broad phrase matcher satisfy R4's credential-evidence branch.
        rules = self._rules(
            subject="Delivery notice",
            body=warning,
            urls=[{
                "url": "https://redirect.example.test/continue",
                "destination": "https://redirect.example.test/continue",
                "clickable": True,
                "indicators": ["displayed link text points to a different domain"],
            }],
        )
        self.assertNotIn("POC3_R4", {rule["id"] for rule in rules})

    def test_delivery_instructions_and_informational_mentions_are_not_credential_requests(self):
        cases = (
            "Show the delivery OTP to the courier at handover; no code is requested by email.",
            "The account help page lists a phone number and explains CVV and bank details.",
            "Never disclose your OTP, PIN, CVV or password in response to an email.",
        )
        for text in cases:
            with self.subTest(case_index=cases.index(text)):
                self.assertFalse(
                    security_analysis._has_affirmative_credential_disclosure_request(text)
                )
                self.assertEqual(security_analysis._credential_disclosure_evidence(text), "")
                self.assertFalse(security_analysis._is_direct_credential_handoff(text))

    def test_password_reset_options_and_unrelated_ui_actions_are_not_sensitive_requests(self):
        exact_reset_option = (
            "Request your pick-up LetΓÇÖs get you ready to ride. Forgotten your password? "
            "Request a link to reset your password here."
        )
        self.assertTrue(security_analysis._is_authentication_verification_message(
            "Get ready to ride", exact_reset_option,
        ))
        self.assertFalse(
            security_analysis._has_affirmative_additional_sensitive_information_request(
                "Get ready to ride " + exact_reset_option
            )
        )

        separate_ui_mentions = (
            "Request your pick-up. LetΓÇÖs get you ready to ride. Forgotten your password?"
        )
        self.assertFalse(
            security_analysis._has_affirmative_additional_sensitive_information_request(
                separate_ui_mentions
            )
        )

    def test_explicit_sensitive_disclosure_requests_remain_detected(self):
        cases = (
            "Enter your password to continue.",
            "Share your CVV to verify the card.",
            "Provide your bank account details to continue.",
            "The transaction workflow requests your UPI PIN.",
        )
        for text in cases:
            with self.subTest(request_kind=text.split()[0].casefold()):
                self.assertTrue(
                    security_analysis._has_affirmative_additional_sensitive_information_request(
                        text
                    )
                )

    def test_otp_disclosure_remains_with_existing_otp_specific_detector(self):
        text = "Share your OTP to confirm the transfer."
        self.assertTrue(security_analysis._has_affirmative_otp_disclosure_request(text))
        self.assertTrue(security_analysis._has_affirmative_credential_disclosure_request(text))
        # OTP harvesting is distinct from requests for additional sensitive data.
        self.assertFalse(
            security_analysis._has_affirmative_additional_sensitive_information_request(text)
        )

    def test_r4_still_detects_an_affirmative_credential_request_with_suspicious_destination(self):
        body = "Please submit your password using the linked account page."
        urls = [{
            "url": "https://redirect.example.test/submit",
            "destination": "https://redirect.example.test/submit",
            "clickable": True,
            "indicators": ["displayed link text points to a different domain"],
        }]
        self.assertTrue(
            security_analysis._has_affirmative_credential_disclosure_request(body)
        )
        self.assertTrue(security_analysis._credential_disclosure_evidence(body))
        self.assertIn("POC3_R4", {
            rule["id"] for rule in self._rules(
                subject="Account verification", body=body, urls=urls,
            )
        })

    def test_credential_request_account_threat_requires_all_three_signals(self):
        rule_id = "POC3_CREDENTIAL_REQUEST_ACCOUNT_THREAT"
        action_destination = [{"url": "https://account.example.test/submit",
                              "destination": "https://account.example.test/submit",
                              "domain": "account.example.test", "clickable": True}]

        positive = self._rules(
            subject="Account access action required",
            body=("Your account will be suspended unless you provide your password "
                  "using the linked sign-in page."),
            urls=action_destination,
        )
        self.assertIn(rule_id, {rule["id"] for rule in positive})
        self.assertEqual(security_analysis.POC3_RULE_RISK_WEIGHTS[rule_id], 3)

        cases = (
            # Protective warning: no affirmative request.
            self._rules(
                subject="Delivery verification",
                body="Your delivery OTP is ready. Never share your OTP or password.",
                urls=action_destination,
            ),
            # Legitimate delivery and OTP-security wording.
            self._rules(
                subject="Delivery update",
                body="Use the delivery OTP at handover. We will never ask you to share it.",
                urls=action_destination,
            ),
            # Promotional campaign with a reset option, not a request to disclose credentials.
            self._rules(
                subject="Member offer and account options",
                body="Enjoy the member offer. A password-reset option is available in settings.",
                urls=action_destination,
            ),
            # Account threat and link, but no affirmative credential request.
            self._rules(
                subject="Account access warning",
                body="Your account may be suspended. Review the notice using the link.",
                urls=action_destination,
            ),
            # Credential request and destination, but no coercive account threat.
            self._rules(
                subject="Account sign-in",
                body="Please provide your password using the linked sign-in page.",
                urls=action_destination,
            ),
            # Credential request and threat, but no destination.
            self._rules(
                subject="Account access action required",
                body="Your account will be suspended unless you provide your password.",
            ),
        )
        for rules in cases:
            with self.subTest(rule_ids=sorted(rule["id"] for rule in rules)):
                self.assertNotIn(rule_id, {rule["id"] for rule in rules})

    def test_otp_phishing_evidence_requires_request_route_and_corroboration(self):
        self.assertTrue(security_analysis._has_affirmative_otp_disclosure_request(
            "Reply with your OTP to continue."
        ))
        self.assertTrue(security_analysis._has_otp_disclosure_by_reply(
            "Reply with your OTP to continue."
        ))
        self.assertFalse(security_analysis._has_affirmative_otp_disclosure_request(
            "Your OTP is 482910. Never share it or your password."
        ))
        self.assertFalse(security_analysis._has_affirmative_otp_disclosure_request(
            "Training example: attackers may ask you to share an OTP."
        ))
        self.assertTrue(security_analysis._otp_phishing_evidence(
            "Reply with your OTP to continue.", []
        ))
        self.assertFalse(security_analysis._otp_phishing_evidence(
            "Your OTP is 482910. Never share it.", []
        ))
        self.assertFalse(security_analysis._otp_phishing_evidence(
            "Please disclose your OTP on the verification page.", [{
                "destination": "https://service.example.test/verify",
                "url": "https://service.example.test/verify",
                "indicators": [],
            }],
        ))

    def test_r2_and_r3_are_warnings_without_independent_deception(self):
        r2 = self._rules(
            subject="University account verification",
            body="Please verify the account details at https://portal.example/verify.",
            sender="alerts@sender.example",
            urls=[{"domain": "portal.example", "destination": "https://portal.example/verify",
                   "clickable": True, "indicators": []}],
            auth={"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"},
        )
        self.assertEqual({rule["id"] for rule in r2}, {"POC3_R2"})
        r3 = self._rules(
            subject="University account verification", body="Please verify the account details.",
            sender="Alex Doe <alex.doe@gmail.com>",
            auth={"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"},
        )
        self.assertEqual({rule["id"] for rule in r3}, {"POC3_R3"})

    def test_prize_and_fake_security_rules_require_corroboration(self):
        suspicious = [{"domain": "attacker.example", "clickable": True,
                       "indicators": ["Displayed link text points to a different domain than the destination"]}]
        prize_rules = self._rules(
            subject="Spin the wheel to win a cash prize",
            body="Claim your reward now.", sender="Rewards <mailer@unknown.example>",
            urls=suspicious,
            auth={"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"},
        )
        self.assertIn("POC3_PRIZE_SCAM", {rule["id"] for rule in prize_rules})
        safe_prize = self._rules(
            subject="You have won a voucher", body="Redeem the advertised voucher in our store.",
            sender="Offers <offers@shop.example>",
            auth={"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"},
        )
        self.assertNotIn("POC3_PRIZE_SCAM", {rule["id"] for rule in safe_prize})
        alert_without_corroboration = self._rules(
            subject="Unusual sign-in detected", body="Review your recent account activity.",
            sender="security@service.example",
            auth={"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"},
        )
        self.assertNotIn("POC3_FAKE_SECURITY_ALERT", {
            rule["id"] for rule in alert_without_corroboration
        })

    def test_prize_sensitive_data_request_needs_independent_deception(self):
        auth = {"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"}
        subject = "You have won a prize"
        body = "To claim your prize, provide your national ID and date of birth."
        no_corroboration = {rule["id"] for rule in self._rules(
            subject=subject, body=body, sender="notice@sender.example", auth=auth,
        )}
        self.assertIn("POC3_PRIZE_IDENTITY_REVIEW", no_corroboration)
        self.assertNotIn("POC3_PRIZE_SCAM", no_corroboration)

        # Reuse the generic existing claimed-brand/domain mismatch signal; the
        # synthetic association is scoped to this test and adds no app exception.
        with patch.dict(security_analysis.BRAND_DOMAINS, {
            "Test Organizer": {"organizer.example"},
        }):
            corroborated = {rule["id"] for rule in self._rules(
                subject=subject, body=body, sender="notice@sender.example",
                display_name="Test Organizer Rewards", auth=auth,
            )}
        self.assertIn("POC3_PRIZE_SCAM", corroborated)
        self.assertNotIn("POC3_PRIZE_IDENTITY_REVIEW", corroborated)

    def test_generic_identity_check_survey_delivery_and_account_verification_are_not_prize_phishing(self):
        auth = {"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"}
        cases = (
            ("Identity verification", "Please verify your identity to finish setting up your account."),
            ("Delivery update", "Confirm your delivery address for the parcel."),
            ("Survey request", "Please complete our survey and share your feedback."),
            ("Prize notice", "You have won a voucher. Redeem it in our store; no identity details are requested."),
        )
        for subject, body in cases:
            with self.subTest(subject=subject):
                ids = {rule["id"] for rule in self._rules(
                    subject=subject, body=body, sender="notice@service.example", auth=auth,
                )}
                self.assertNotIn("POC3_PRIZE_SCAM", ids)
                self.assertNotIn("POC3_PRIZE_IDENTITY_REVIEW", ids)

    def test_suspected_prize_phishing_requires_linked_unexpected_claim_context(self):
        subject = "You have been selected for a prize"
        body = (
            "To claim your prize, verify your identity using the link below: "
            "https://claim.example/giveaway/claim"
        )
        urls = [{
            "destination": "https://claim.example/giveaway/claim",
            "domain": "claim.example",
            "display_text": "https://claim.example/giveaway/claim",
            "clickable": True,
            "indicators": [],
        }]
        rules = self._rules(
            subject=subject, body=body, sender="notice@sender.example", urls=urls,
        )
        ids = {rule["id"] for rule in rules}
        self.assertIn("POC3_SUSPECTED_PRIZE_PHISHING", ids)
        self.assertNotIn("POC3_PRIZE_SCAM", ids)

        negative_cases = (
            # A real contest entry and same-organization link make the prize
            # claim expected, even though the message contains verification.
            {
                "subject": "Winner confirmation for your contest entry",
                "body": "After you entered, you won a prize. To claim it, verify your identity at https://service.example/claim.",
                "sender": "contest@service.example",
                "urls": [{
                    "destination": "https://service.example/claim",
                    "domain": "service.example",
                    "display_text": "https://service.example/claim",
                    "clickable": True,
                    "indicators": [],
                }],
            },
            # A third-party destination is not enough without required identity
            # verification and unexpected-winner context.
            {
                "subject": "A prize is available",
                "body": "Claim your advertised prize through this link.",
                "sender": "offers@sender.example",
                "urls": urls,
            },
            # An unrelated clickable footer link cannot borrow the prize claim
            # and identity language from the body.
            {
                "subject": subject,
                "body": "To claim your prize, verify your identity. Footer: unsubscribe.",
                "sender": "notice@sender.example",
                "urls": [{
                    "destination": "https://footer.example/unsubscribe",
                    "domain": "footer.example",
                    "display_text": "unsubscribe",
                    "clickable": True,
                    "indicators": [],
                }],
            },
        )
        for case in negative_cases:
            with self.subTest(subject=case["subject"]):
                ids = {rule["id"] for rule in self._rules(**case)}
                self.assertNotIn("POC3_SUSPECTED_PRIZE_PHISHING", ids)
                self.assertNotIn("POC3_PRIZE_SCAM", ids)


class POC3PhishingClassificationPolicyTests(unittest.TestCase):
    AUTH_PASS = {
        "Authentication-Results": (
            "mx; spf=pass smtp.mailfrom=service.example; dkim=pass header.d=service.example; "
            "dmarc=pass header.from=service.example"
        ),
    }

    @staticmethod
    def _run(subject, body, *, sender="notice@service.example", display_name="",
             html_body="", headers=None, p3="phishing", p2_result=None):
        spam_result = p2_result or {
            "prediction": "non-spam", "final_prediction": "non-spam",
            "raw_prediction": "non-spam", "original_ml_prediction": "non-spam",
            "decision_score": -0.9, "rule_applied": False, "rule_code": None,
            "spam_evidence": {
                "unsolicited_intent": False, "promotional_offer": False,
                "call_to_action": False, "bulk_distribution": False,
            },
        }

        def fake_model(_artifact, _text, mode):
            return {
                "prediction": p3 if mode == "phishing" else "unavailable",
                "decision_score": 0.8 if p3 == "phishing" else -0.8,
                "confidence": None, "model_score_strength": "high",
                "score_distance_from_threshold": 0.8,
            }

        with patch.object(security_analysis, "_load_model", return_value=({
            "decision_threshold": -0.07049747833462386,
        }, None)), \
             patch.object(security_analysis, "_model_result", side_effect=fake_model), \
             patch.object(security_analysis, "predict_poc2_email", return_value=spam_result), \
             patch.object(security_analysis, "_category_result", return_value={
                 "categories": [], "status": "synthetic", "error": None,
             }), \
             patch.object(security_analysis, "assess_transaction_review", return_value={
                 "review": False, "reason": "", "authentication": "present",
             }):
            return security_analysis.analyze_email({
                "sender": f"{display_name} <{sender}>" if display_name else sender,
                "subject": subject, "body": body, "html_body": html_body,
                "headers": dict(headers if headers is not None else POC3PhishingClassificationPolicyTests.AUTH_PASS),
            })

    def test_deceptive_prize_and_giveaway_combinations_are_phishing(self):
        cases = (
            (
                "Spin the wheel to win a cash prize",
                "Claim your prize now.",
                "Rewards <mailer@unknown.example>",
                '<a href="https://attacker.example/claim">https://rewards.example/claim</a>',
            ),
            (
                "You have won a free iPhone",
                "Claim the giveaway reward before it expires.",
                "Apple Support <security@attacker.example>",
                '<a href="https://attacker.example/gift">https://apple.com/gift</a>',
            ),
            (
                "Cash prize voucher winner",
                "Redeem your voucher and pay a processing fee to release the reward.",
                "Prize Desk <notice@unknown.example>",
                '<a href="https://attacker.example/redeem">https://claim.example/redeem</a>',
            ),
        )
        for subject, body, sender, html_body in cases:
            with self.subTest(subject_type="synthetic prize scenario"):
                result = self._run(
                    subject, body, sender=sender, html_body=html_body, p3="phishing",
                )
                self.assertEqual(result["classification"], "Phishing")
                self.assertEqual(result["inbox_tab"], "Phishing")
                self.assertTrue({rule["id"] for rule in result["poc3_rules"]}.intersection({
                    "POC3_PRIZE_SCAM", "POC3_R4", "POC3_BRAND_IMPERSONATION",
                }))

    def test_prize_identity_request_without_corroboration_routes_to_review(self):
        result = self._run(
            "You have won a voucher",
            "To claim your prize, verify your identity. No specific information is listed.",
            sender="notice@service.example",
            p3="phishing",
        )
        ids = {rule["id"] for rule in result["poc3_rules"]}
        self.assertIn("POC3_PRIZE_IDENTITY_REVIEW", ids)
        self.assertNotIn("POC3_PRIZE_SCAM", ids)
        self.assertEqual(result["classification"], "Review")
        self.assertEqual(result["routing_reason_code"], "ROUTE_PRIZE_IDENTITY_REVIEW")

    def test_suspected_prize_phishing_routes_to_review_before_poc2_spam(self):
        p2_spam = {
            "prediction": "spam", "final_prediction": "spam",
            "raw_prediction": "spam", "original_ml_prediction": "spam",
            "decision_score": 0.8, "rule_applied": True,
            "rule_code": "DECEPTIVE_PRIZE_REWARD_CLAIM",
            "spam_evidence": {
                "unsolicited_intent": False, "promotional_offer": True,
                "call_to_action": True, "bulk_distribution": False,
            },
        }
        result = self._run(
            "You have been selected for a prize",
            "To claim your prize, verify your identity using this link: "
            "https://claim.example/giveaway/claim",
            sender="notice@sender.example",
            html_body=(
                '<a href="https://claim.example/giveaway/claim">'
                'https://claim.example/giveaway/claim</a>'
            ),
            headers={
                "Authentication-Results": (
                    "mx; spf=pass smtp.mailfrom=sender.example; "
                    "dkim=pass header.d=sender.example; "
                    "dmarc=pass header.from=sender.example"
                ),
            },
            p3="phishing", p2_result=p2_spam,
        )
        ids = {rule["id"] for rule in result["poc3_rules"]}
        self.assertIn("POC3_SUSPECTED_PRIZE_PHISHING", ids)
        self.assertNotIn("POC3_PRIZE_SCAM", ids)
        self.assertEqual(result["classification"], "Review")
        self.assertEqual(result["routing_reason_code"], "ROUTE_SUSPECTED_PRIZE_PHISHING")

    def test_genuine_promotion_and_account_verification_do_not_become_suspected_prize_phishing(self):
        promotion = self._run(
            "Spin the wheel for a chance to win a prize",
            "Enter the promotional giveaway using the link below.",
            sender="offers@service.example", p3="legitimate",
        )
        self.assertNotIn("POC3_SUSPECTED_PRIZE_PHISHING", {
            rule["id"] for rule in promotion["poc3_rules"]
        })

        legitimate_winner = self._run(
            "A result for your contest entry",
            "You entered our draw and have won a voucher. Redeem it through the published "
            "rewards process; no identity details are requested.",
            sender="contests@service.example", p3="legitimate",
        )
        winner_rule_ids = {rule["id"] for rule in legitimate_winner["poc3_rules"]}
        self.assertNotIn("POC3_SUSPECTED_PRIZE_PHISHING", winner_rule_ids)
        self.assertNotIn("POC3_PRIZE_SCAM", winner_rule_ids)
        self.assertEqual(legitimate_winner["classification"], "Safe")

        account_verification = self._run(
            "Verify your account",
            "Confirm your identity to finish setting up your account.",
            sender="security@service.example", p3="legitimate",
        )
        self.assertNotIn("POC3_SUSPECTED_PRIZE_PHISHING", {
            rule["id"] for rule in account_verification["poc3_rules"]
        })

    def test_confirmed_prize_phishing_takes_priority_over_poc2_spam(self):
        p2_spam = {
            "prediction": "spam", "final_prediction": "spam",
            "raw_prediction": "spam", "original_ml_prediction": "spam",
            "decision_score": 0.8, "rule_applied": True,
            "rule_code": "DECEPTIVE_PRIZE_REWARD_CLAIM",
            "spam_evidence": {
                "unsolicited_intent": False, "promotional_offer": True,
                "call_to_action": True, "bulk_distribution": False,
            },
        }
        result = self._run(
            "Spin the wheel to win a cash prize",
            "Claim your reward now.",
            sender="notice@service.example",
            html_body=(
                '<a href="https://attacker.example/claim">'
                'https://trusted.example/claim</a>'
            ),
            p3="phishing", p2_result=p2_spam,
        )
        self.assertIn("POC3_PRIZE_SCAM", {rule["id"] for rule in result["poc3_rules"]})
        self.assertEqual(result["classification"], "Phishing")
        self.assertEqual(result["routing_reason_code"], "ROUTE_CONFIRMED_PHISHING")

    def test_fake_sbi_and_iphone_impersonation_are_phishing(self):
        cases = (
            (
                "SBI account security",
                "Your SBI account will be blocked. Enter your online banking credentials to restore access.",
                "SBI Support <security@attacker.example>",
                '<a href="https://attacker.example/login">https://onlinesbi.sbi/login</a>',
            ),
            (
                "Free iPhone reward claim",
                "Claim the free iPhone prize. Enter your password to receive the reward.",
                "Apple Rewards <offers@attacker.example>",
                '<a href="https://attacker.example/claim">https://apple.com/claim</a>',
            ),
        )
        for subject, body, sender, html_body in cases:
            with self.subTest(impersonation="synthetic brand-lookalike scenario"):
                result = self._run(
                    subject, body, sender=sender, html_body=html_body,
                    p3="phishing",
                )
                rule_ids = {rule["id"] for rule in result["poc3_rules"]}
                self.assertEqual(result["classification"], "Phishing")
                self.assertEqual(result["inbox_tab"], "Phishing")
                self.assertTrue(rule_ids.intersection({
                    "POC3_BRAND_IMPERSONATION", "POC3_PRIZE_SCAM", "POC3_R4",
                }))

    def test_fake_security_and_credential_harvesting_combinations_are_phishing(self):
        cases = (
            (
                "Unusual sign-in detected",
                "Verify your account immediately or access will be suspended.",
                "Security <notice@attacker.example>",
                '<a href="https://attacker.example/verify">https://service.example/verify</a>',
                {**self.AUTH_PASS},
            ),
            (
                "Your account will be suspended",
                "Enter your password to prevent account suspension.",
                "Service Support <notice@service.example>",
                '<a href="https://service.example.login.attacker.example/verify">Verify account</a>',
                {**self.AUTH_PASS},
            ),
            (
                "Verify your bank account",
                "Enter your OTP immediately to prevent the account from being blocked.",
                "Bank Support <notice@attacker.example>",
                '<a href="https://attacker.example/check">https://bank.example/check</a>',
                {"Authentication-Results": (
                    "mx; spf=fail smtp.mailfrom=attacker.example; dkim=fail header.d=attacker.example; "
                    "dmarc=fail header.from=bank.example"
                )},
            ),
            (
                "Review secure account access",
                "Enter your password to sign in and review the account.",
                "Account Desk <notice@service.example>",
                '<a href="https://service.example/login?redirect=https://attacker.example">Sign in</a>',
                {**self.AUTH_PASS},
            ),
        )
        for subject, body, sender, html_body, headers in cases:
            with self.subTest(subject_type="synthetic security-lure scenario"):
                result = self._run(
                    subject, body, sender=sender, html_body=html_body, headers=headers,
                )
                self.assertEqual(result["classification"], "Phishing")
                self.assertEqual(result["inbox_tab"], "Phishing")
                self.assertTrue({rule["id"] for rule in result["poc3_rules"]}.intersection({
                    "POC3_R4", "POC3_R5", "POC3_FAKE_SECURITY_ALERT",
                    "POC3_BRAND_IMPERSONATION",
                }))

    def test_delivered_otp_receipt_and_academic_or_service_messages_are_not_phishing(self):
        cases = (
            ("Sign-in verification code", "Your OTP is 482910. Never share it.", "notice@service.example", "", self.AUTH_PASS),
            ("Bank transaction complete", "Your account was debited INR 850. Reference TX-882901.", "alerts@service.example", "", self.AUTH_PASS),
            ("Payment receipt", "Payment successful. Receipt reference PAY-99182. Amount INR 640. View receipt.", "receipts@service.example", '<a href="https://payments.example/receipt">View receipt</a>', self.AUTH_PASS),
            ("Order confirmed", "Your order is confirmed. Order reference ORD-94021. Track your delivery.", "orders@service.example", '<a href="https://delivery.example/track">Track delivery</a>', self.AUTH_PASS),
            ("Travel booking confirmed", "Booking confirmed. PNR AB12CD. Departure is 12 Dec 2026.", "bookings@service.example", "", self.AUTH_PASS),
            ("Examination timetable", "The examination timetable is available in the student portal.", "registrar@university.example", "", self.AUTH_PASS),
            ("Weekly digest", "This week's newsletter includes new articles and member updates. Manage preferences or unsubscribe.", "digest@service.example", "", {
                **self.AUTH_PASS, "List-ID": "<weekly.service.example>",
                "List-Unsubscribe": "<https://service.example/unsubscribe>",
            }),
            ("Security activity notice", "A new sign-in to your account was recorded. If this was not you, contact support using the usual app.", "security@service.example", "", self.AUTH_PASS),
        )
        for subject, body, sender, html_body, headers in cases:
            with self.subTest(category="synthetic legitimate-purpose counterpart"):
                result = self._run(
                    subject, body, sender=sender, html_body=html_body,
                    headers=headers, p3="legitimate",
                )
                self.assertNotEqual(result["classification"], "Phishing")

    def test_legitimate_otp_with_do_not_share_warning_routes_primary(self):
        result = self._run(
            "Sign-in verification code",
            "Your verification code is 482910. Never share your OTP or password.",
            p3="legitimate",
        )
        self.assertEqual(result["classification"], "Safe")
        self.assertEqual(result["inbox_tab"], "Primary")
        self.assertNotIn("POC3_R4", {rule["id"] for rule in result["poc3_rules"]})
        self.assertNotIn("POC3_OTP_HARVESTING", {rule["id"] for rule in result["poc3_rules"]})

    def test_protective_credential_warning_does_not_confirm_r4_harvesting(self):
        captured_context = {}
        original_classifier = security_analysis.classify_email

        def capture_context(evidence):
            captured_context.update(evidence.get("security_context", {}))
            return original_classifier(evidence)

        with patch.object(security_analysis, "classify_email", side_effect=capture_context):
            result = self._run(
                "Delivery update",
                "Your parcel is on its way. Never share your phone number, bank "
                "details, card number, CVV or OTP by phone or email.",
                html_body='<a href="https://delivery.example.test/track">Track delivery</a>',
                p3="phishing",
            )

        self.assertFalse(captured_context["confirmed_credential_harvesting"])
        self.assertFalse(captured_context["confirmed_phishing_evidence"])
        self.assertNotIn("POC3_R4", {rule["id"] for rule in result["poc3_rules"]})

    def test_affirmative_r4_credential_harvesting_remains_confirmed(self):
        captured_context = {}
        original_classifier = security_analysis.classify_email

        def capture_context(evidence):
            captured_context.update(evidence.get("security_context", {}))
            return original_classifier(evidence)

        with patch.object(security_analysis, "classify_email", side_effect=capture_context):
            result = self._run(
                "Account access required",
                "Reply with your password to restore account access or the account "
                "will be suspended.",
                p3="phishing",
            )

        self.assertIn("POC3_R4", {rule["id"] for rule in result["poc3_rules"]})
        self.assertTrue(captured_context["confirmed_credential_harvesting"])
        self.assertEqual(result["classification"], "Phishing")

    def test_password_reset_link_option_does_not_enter_sensitive_otp_review(self):
        body = (
            "Request your pick-up LetΓÇÖs get you ready to ride. Forgotten your password? "
            "Request a link to reset your password here."
        )
        authentication_workflow = security_analysis._is_authentication_verification_message(
            "Get ready to ride", body,
        )
        otp_additional_sensitive_request = (
            authentication_workflow
            and security_analysis._has_affirmative_additional_sensitive_information_request(
                "Get ready to ride " + body
            )
        )
        self.assertTrue(authentication_workflow)
        self.assertFalse(otp_additional_sensitive_request)

        result = self._run("Get ready to ride", body, p3="legitimate")
        self.assertNotEqual(result["routing_reason_code"],
                            "ROUTE_OTP_ADDITIONAL_SENSITIVE_INFORMATION")
        self.assertNotEqual(result["classification"], "Review")

    def test_otp_provided_without_warning_is_not_automatically_phishing(self):
        result = self._run(
            "Your sign-in code",
            "Your OTP is 482910 to complete sign-in.",
            p3="phishing",
        )
        self.assertEqual(result["classification"], "Safe")
        self.assertEqual(result["inbox_tab"], "Primary")

    def test_actual_otp_disclosure_request_is_detected(self):
        text = "Reply with your OTP to complete the account check."
        self.assertTrue(security_analysis._has_affirmative_otp_disclosure_request(text))
        self.assertTrue(security_analysis._has_otp_disclosure_by_reply(text))
        self.assertFalse(security_analysis._has_protective_otp_warning(text))

    def test_otp_request_with_credential_harvesting_evidence_routes_phishing(self):
        result = self._run(
            "Account verification required",
            "Reply with your OTP and password to restore account access.",
            p3="phishing",
        )
        rule_ids = {rule["id"] for rule in result["poc3_rules"]}
        self.assertEqual(result["classification"], "Phishing")
        self.assertEqual(result["inbox_tab"], "Phishing")
        self.assertIn("POC3_OTP_HARVESTING", rule_ids)
        self.assertEqual(
            security_analysis.POC3_RULE_RISK_WEIGHTS["POC3_OTP_HARVESTING"], 3
        )

    def test_shipment_email_with_otp_safety_footer_routes_primary(self):
        result = self._run(
            "Shipment out for delivery",
            "Your parcel is out for delivery. Share the handover OTP with the courier "
            "at delivery. Never share your OTP or password by phone or email.",
            p3="legitimate",
        )
        self.assertEqual(result["classification"], "Safe")
        self.assertEqual(result["inbox_tab"], "Primary")
        self.assertNotIn("POC3_R4", {rule["id"] for rule in result["poc3_rules"]})
        self.assertNotIn("POC3_OTP_HARVESTING", {rule["id"] for rule in result["poc3_rules"]})

    def test_password_reset_option_without_credential_request_routes_primary(self):
        result = self._run(
            "Monthly product newsletter",
            "The account settings include a password-reset option. Read product updates "
            "or manage preferences.",
            headers={
                **self.AUTH_PASS,
                "List-ID": "<updates.service.example>",
                "List-Unsubscribe": "<https://service.example/unsubscribe>",
            },
            p3="legitimate",
        )
        self.assertEqual(result["classification"], "Safe")
        self.assertEqual(result["inbox_tab"], "Primary")
        self.assertFalse(security_analysis._has_credential_disclosure_request(
            "The account settings include a password-reset option."
        ))

    def test_coercive_account_threat_with_suspicious_verification_routes_phishing(self):
        result = self._run(
            "Account verification required",
            "Reply with your OTP immediately or your account will be suspended. "
            "Use the verification page to restore access.",
            html_body='<a href="http://unrelated.example.test/verify">Verify account</a>',
            p3="phishing",
        )
        rule_ids = {rule["id"] for rule in result["poc3_rules"]}
        self.assertEqual(result["classification"], "Phishing")
        self.assertEqual(result["inbox_tab"], "Phishing")
        self.assertTrue({"POC3_OTP_HARVESTING", "POC3_FAKE_SECURITY_ALERT"}.intersection(rule_ids))

    def test_marketing_claim_cta_does_not_turn_external_https_campaign_into_r2_phishing(self):
        result = self._run(
            "Weekly newsletter: seasonal offer",
            "This week's newsletter features a 20% discount. Claim the offer and shop now. Unsubscribe.",
            sender="newsletter@service.example",
            html_body='<a href="https://campaign.example/click">Shop now</a>',
            headers={
                **self.AUTH_PASS,
                "List-ID": "<weekly.service.example>",
                "List-Unsubscribe": "<https://service.example/unsubscribe>",
            },
            p3="legitimate",
        )
        self.assertNotIn("POC3_R2", {rule["id"] for rule in result["poc3_rules"]})
        self.assertNotEqual(result["classification"], "Phishing")
        self.assertEqual(result["inbox_tab"], "Primary")

    def test_ambiguous_r2_r3_shortened_and_missing_authentication_are_not_phishing(self):
        tests = (
            {
                "sender": "Alex Doe <alex.doe@gmail.com>",
                "subject": "University account verification",
                "body": "Please verify the account update.",
                "html_body": '<a href="https://portal.example/verify">Verify</a>',
                "headers": {"Authentication-Results": (
                    "mx; spf=pass smtp.mailfrom=gmail.com; dkim=pass header.d=gmail.com; "
                    "dmarc=pass header.from=gmail.com"
                )},
            },
            {
                "sender": "notice@service.example",
                "subject": "Account notice",
                "body": "Please review this account update.",
                "html_body": '<a href="https://bit.ly/abc123">Review</a>',
                "headers": self.AUTH_PASS,
            },
            {
                "sender": "notice@service.example",
                "subject": "A routine notice",
                "body": "Please review the update.",
                "headers": {},
            },
        )
        for scenario in tests:
            with self.subTest(scenario=scenario["subject"]):
                result = self._run(**scenario, p3="phishing")
                self.assertEqual(result["ml"]["phishing"]["prediction"], "phishing")
                expected = "Review" if scenario["subject"] in {
                    "University account verification", "Account notice",
                } else "Safe"
                self.assertEqual(result["classification"], expected)
                self.assertEqual(result["inbox_tab"], "Review" if expected == "Review" else "Primary")


class POC2PatternRegressionTests(unittest.TestCase):
    def test_varied_transaction_phrasing_requires_event_and_specific_details(self):
        cases = [
            ("Card purchase successful", "Your card purchase was successful. Reference TX-CARD-9301. Amount INR 1,200."),
            ("Account debit alert", "Your account was debited with INR 900. UPI reference TX-UPI-4408. Account ending XX4821."),
            ("Transaction successful", "Your NEFT transfer was completed. Reference TX-NEFT-9932. Amount INR 8,200."),
            ("IMPS credit notification", "Your IMPS payment was received. Reference TX-IMPS-8123. Amount INR 700."),
            ("Settlement completed", "The settlement was processed. Reference ST-99214. Total amount INR 3,100."),
        ]
        for subject, body in cases:
            with self.subTest(subject=subject):
                result = predict_poc2_email(subject=subject, body=body, sender="notice@bank.example")
                self.assertEqual(result["rule_code"], "TRANSACTIONAL_EVENT")
                self.assertEqual(result["final_prediction"], "non-spam")

    def test_transaction_keyword_without_corroborating_event_does_not_auto_pass(self):
        prediction, code, _ = _evidence_rule(
            "UPI account notice", "UPI account information is available.",
            original_prediction="spam",
        )
        self.assertNotEqual(prediction, "non-spam")
        self.assertNotEqual(code, "TRANSACTIONAL_EVENT")

    def test_natural_promotional_cta_variants_are_recognized(self):
        phrases = [
            "Claim a 25% discount now", "Shop immediately", "Buy before the offer expires",
            "Grab the deal", "Redeem now",
        ]
        for phrase in phrases:
            with self.subTest(phrase=phrase):
                self.assertIsNotNone(_PROMO_CTA_RE.search(phrase))

    def test_promotional_offer_and_cta_without_bulk_evidence_remains_review(self):
        prediction, code, _ = _evidence_rule(
            "Special offer", "Claim a 25% discount now. Shop immediately.",
            original_prediction="spam", headers={}, distribution_evidence=None,
        )
        self.assertEqual(prediction, "review")
        self.assertEqual(code, "PROMOTIONAL_UNCERTAIN")

    def test_html_text_ignores_script_and_style_but_decodes_entities(self):
        self.assertEqual(
            security_analysis._html_visible_text(
                "<p>Payment &amp; order confirmed</p><script>send password</script>"
                "<style>hidden styling</style>"
            ),
            "Payment & order confirmed",
        )
        links = security_analysis._extract_urls(
            "https://plain.example/path",
            '<a href="https://click.example/verify">Verify</a>',
        )
        self.assertEqual({item["url"]: item["clickable"] for item in links}, {
            "https://plain.example/path": False,
            "https://click.example/verify": True,
        })

    def test_unsubscribe_uri_must_be_syntactically_valid(self):
        self.assertTrue(security_analysis._valid_list_unsubscribe({
            "List-Unsubscribe": "<mailto:remove@example.com>, <https://example.com/unsubscribe>"
        }))
        self.assertFalse(security_analysis._valid_list_unsubscribe({
            "List-Unsubscribe": "<mailto:invalid@>, <javascript:alert(1)>"
        }))
        self.assertFalse(security_analysis._strict_dkim_alignment({
            "Received-SPF": "dkim=pass header.d=example.com"
        }, "example.com"))

    def test_r5_combined_workflow_preserves_component_results(self):
        def fake_load(name):
            if name == "phishing_detector.pkl":
                return {"decision_threshold": 0.0}, None
            return None, "synthetic test"

        def fake_poc2(**_kwargs):
            return {
                "prediction": "review", "original_ml_prediction": "review",
                "final_prediction": "review", "raw_prediction": "spam",
                "decision_score": 0.1, "rule_applied": False,
                "rule_code": None, "rule_reason": None,
            }

        def fake_model(_artifact, _text, mode):
            return {"prediction": "legitimate" if mode == "phishing" else "unavailable",
                    "decision_score": -0.1, "confidence": None}

        with patch.object(security_analysis, "_load_model", side_effect=fake_load), \
                patch.object(security_analysis, "predict_poc2_email", side_effect=fake_poc2), \
                patch.object(security_analysis, "_model_result", side_effect=fake_model):
            result = security_analysis.analyze_email({
                "sender": "mail@example.com", "subject": "Weekly offers",
                "body": "Browse this week's offers and manage your preferences.",
                "headers": {
                    "Authentication-Results": "mx; dkim=pass header.d=example.com",
                    "List-Unsubscribe": "<https://example.com/unsubscribe>",
                },
            })

        self.assertEqual(result["classification"], "Safe")
        self.assertEqual(result["combined_workflow"]["decision"], "Safe")
        self.assertEqual(result["combined_workflow"]["rule_id"], "POC2_R5")
        self.assertFalse(result["recommended_action"].startswith("Review the message carefully"))
        self.assertEqual(result["ml"]["spam"]["final_prediction"], "review")
        self.assertEqual(result["ml"]["phishing"]["prediction"], "legitimate")
        self.assertEqual(result["classification_rule_id"], result["routing_reason_code"])


class RecipientFeedbackApiTrustTests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def test_client_supplied_unwanted_flag_is_ignored_without_verified_account_feedback(self):
        payload = {
            "email_id": 17,
            "sender": "sender@example.test",
            "subject": "Prize offer",
            "body": "A giveaway is available; enter now to win.",
            "verified_recipient_reported_unwanted": True,
            "distribution_evidence": {"recipient_reported_unwanted": True},
        }
        with patch("backend.app.current_user_id", return_value=None), \
                patch("backend.app.feedback_repository.get_verified_recipient_feedback") as lookup, \
                patch("backend.app.analyze_email", return_value={"ok": True}) as analyze:
            response = self.client.post("/api/analyze", json=payload)
        self.assertEqual(response.status_code, 200)
        lookup.assert_not_called()
        analyze.assert_called_once_with(payload)

    def test_authenticated_owned_feedback_is_passed_as_verified_server_context(self):
        payload = {
            "email_id": 17,
            "sender": "sender@example.test",
            "subject": "Prize offer",
            "body": "A giveaway is available; enter now to win.",
        }
        token = VerifiedRecipientFeedback(
            user_id=8,
            email_id=17,
            message_fingerprint=message_fingerprint(
                payload["sender"], payload["subject"], payload["body"]
            ),
        )
        self.client.set_cookie("phishsense_session", "synthetic-session-cookie")
        with patch("backend.app.current_user_id", return_value=8), \
                patch("backend.app.feedback_repository.get_verified_recipient_feedback", return_value=token), \
                patch("backend.app.analyze_email", return_value={"ok": True}) as analyze:
            response = self.client.post("/api/analyze", json=payload)
        self.assertEqual(response.status_code, 200)
        analyze.assert_called_once_with(payload, verified_recipient_feedback=token)

    def test_poc4_contextual_financial_and_promotional_category_policy(self):
        transaction = normalize_poc4_categories(
            [], "Bank debit alert", "A debit was posted to your account. Amount INR 2500; reference number 8421."
        )
        statement = normalize_poc4_categories(
            [], "Monthly account statement", "Your statement is ready for download."
        )
        shopping_offer = normalize_poc4_categories(
            [], "Seasonal shop offer", "Save 20% on selected products. Shop now to view the collection."
        )
        brand_campaign = normalize_poc4_categories(
            [], "New collection offer", "Explore our products and shop now to see the seasonal sale."
        )
        bank_product_offer = normalize_poc4_categories(
            ["Finance & Bills"], "New credit card offer",
            "Apply now for a rewards card and explore the offer."
        )
        receipt = normalize_poc4_categories(
            [], "Payment receipt", "Payment successful. A discount was applied to purchase 8421."
        )
        self.assertIn("Finance and Bills", transaction)
        self.assertIn("Finance and Bills", statement)
        self.assertEqual(shopping_offer, ["Promotions"])
        self.assertEqual(brand_campaign, ["Promotions"])
        self.assertEqual(bank_product_offer, ["Promotions"])
        self.assertEqual(receipt, ["Finance and Bills"])

    def test_poc4_canonical_labels_keep_valid_multilabel_results(self):
        self.assertEqual(
            normalize_poc4_categories([
                "Business", "Customer Support", "Events & Invitations", "Finance & Bills",
                "Job Application", "Newsletters", "Personal", "Promotions", "Reminders",
                "Travel & Bookings",
            ]),
            [
                "Business", "Customer Support", "Events and Invitations", "Finance and Bills",
                "Job Application", "Newsletter", "Personal", "Promotions", "Reminders",
                "Travel and Bookings",
            ],
        )
        self.assertEqual(
            normalize_poc4_categories(["Business", "Customer Support"]),
            ["Business", "Customer Support"],
        )

    def test_poc4_shared_preprocessing_and_threshold_selection(self):
        self.assertEqual(choose_poc4_body("plain body", "<p>same HTML mirror</p>"), "plain body")
        self.assertEqual(choose_poc4_body("  ", "visible HTML body"), "visible HTML body")
        self.assertEqual(
            build_poc4_feature_text("Subject", "Body https://example.test user@example.test"),
            "Subject Subject Subject Subject Subject Body URL EMAIL",
        )
        self.assertEqual(
            threshold_poc4_categories(["A", "B"], [-0.2, 0.1], [-0.3, 0.2]),
            ["A"],
        )
        self.assertEqual(
            threshold_poc4_categories(["A", "B"], [-0.2, -0.1], [0.0, 0.0]),
            [],
        )

    def test_poc4_live_result_is_uncertain_when_no_category_meets_threshold(self):
        from scipy.sparse import csr_matrix

        class StubVectorizer:
            def transform(self, _texts):
                return csr_matrix([[1.0]])

        class StubModel:
            def decision_function(self, _features):
                return [[-0.2, -0.1]]

        artifact = {
            "word_vectorizer": StubVectorizer(),
            "char_vectorizer": StubVectorizer(),
            "model": StubModel(),
            "categories": ["Business", "Personal"],
            "threshold": [0.0, 0.0],
        }
        with patch.object(security_analysis, "_load_model", return_value=(artifact, None)):
            result = security_analysis._category_result("Routine note", "No category cue.")
        self.assertEqual(result, {"categories": [], "status": "uncertain", "error": None})

    def test_poc4_live_result_keeps_one_and_multiple_qualifying_categories(self):
        from scipy.sparse import csr_matrix

        class StubVectorizer:
            def transform(self, _texts):
                return csr_matrix([[1.0]])

        class StubModel:
            def __init__(self, scores):
                self.scores = scores

            def decision_function(self, _features):
                return [self.scores]

        for scores, expected in (
            ([0.2, -0.1], ["Business"]),
            ([0.2, 0.3], ["Business", "Personal"]),
        ):
            artifact = {
                "word_vectorizer": StubVectorizer(),
                "char_vectorizer": StubVectorizer(),
                "model": StubModel(scores),
                "categories": ["Business", "Personal"],
                "threshold": [0.0, 0.0],
            }
            with self.subTest(expected=expected), patch.object(
                security_analysis, "_load_model", return_value=(artifact, None)
            ):
                result = security_analysis._category_result("Routine note", "No category cue.")
                self.assertEqual(result["categories"], expected)
                self.assertEqual(result["status"], "model prediction")

class POC3ReviewOnlyContextEscalationTests(unittest.TestCase):
    @staticmethod
    def _route(subject, body, *, p3="phishing", p2=None, context=None):
        p2_result = p2 or {
            "prediction": "non-spam", "final_prediction": "non-spam",
            "raw_prediction": "non-spam", "rule_applied": False,
            "spam_evidence": {
                "unsolicited_intent": False, "promotional_offer": False,
                "call_to_action": False, "bulk_distribution": False,
            },
        }
        return security_analysis.classify_email({
            "poc2_result": p2_result,
            "poc3_result": {"prediction": p3, "decision_score": 0.7},
            "subject": subject,
            "body": body,
            "security_context": context or {
                "poc3_rules": [], "sender_indicators": [], "urls": [],
                "authentication": {
                    "spf": "pass", "dkim": "pass", "dmarc": "pass",
                    "alignment": "aligned",
                },
                "all_destinations_align": True,
                "risk_score": 0, "risk_level": "low", "security_risk_points": 0,
            },
        })

    def test_sensitive_request_review_requires_affirmative_context_and_model_concern(self):
        affirmative = (
            "Please enter your email account password to download the shared documents."
        )
        result = self._route("A document has been shared", affirmative)
        self.assertEqual(result["classification"], "Review")
        self.assertEqual(
            result["routing_reason_code"],
            "ROUTE_POC3_CONTEXTUAL_SENSITIVE_REQUEST_REVIEW",
        )

        for protective in (
            "We will never request to share your card number, CVV or OTP.",
            "Your transfer is complete. Never share your PIN or password.",
            "Security training explains how attackers ask people to disclose passwords.",
            "> Please provide your account password to continue.",
        ):
            with self.subTest(text=protective):
                self.assertFalse(
                    security_analysis._has_contextual_affirmative_sensitive_information_request(
                        protective
                    )
                )

        self.assertEqual(
            self._route("A document has been shared", affirmative, p3="legitimate")["classification"],
            "Safe",
        )
        transaction = self._route(
            "Transfer completed", "Your account was debited INR 840. Reference TX-4851."
        )
        self.assertEqual(transaction["classification"], "Safe")

    def test_coercive_account_consequence_requires_linked_recipient_action(self):
        result = self._route(
            "Account notice",
            "Verify your account now or access will be suspended.",
        )
        self.assertEqual(result["classification"], "Review")
        self.assertEqual(
            result["routing_reason_code"],
            "ROUTE_POC3_COERCIVE_ACCOUNT_ACTION_REVIEW",
        )

        self.assertFalse(
            security_analysis._has_coercive_account_consequence_tied_to_action(
                "Please verify your contact preferences.\n"
                "Your billing account is restricted due to scheduled maintenance."
            )
        )
        self.assertFalse(
            security_analysis._has_coercive_account_consequence_tied_to_action(
                "Please verify your account settings when convenient."
            )
        )
        self.assertEqual(
            self._route(
                "Account notice", "Verify your account now or access will be suspended.",
                p3="legitimate",
            )["classification"],
            "Safe",
        )

    def test_alternate_coercive_account_wording_routes_ml_warning_to_review(self):
        cases = (
            (
                "Mailbox capacity notice",
                "Unless you renew the mailbox, access will be suspended. Verify your account to keep using it.",
            ),
            (
                "Account access notice",
                "Your online account was blocked after unusual sign-ins. Restore access or your account will be terminated.",
            ),
        )
        for subject, body in cases:
            with self.subTest(subject=subject):
                self.assertTrue(
                    security_analysis._has_contextual_coercive_account_action(
                        subject + "\n" + body
                    )
                )
                result = self._route(subject, body, p3="phishing")
                self.assertEqual(result["classification"], "Review")
                self.assertEqual(
                    result["routing_reason_code"],
                    "ROUTE_POC3_COERCIVE_ACCOUNT_ACTION_REVIEW",
                )

    def test_coercive_account_review_excludes_transaction_reporting_and_generic_updates(self):
        negatives = (
            "A transfer was completed. If this wasn't you, contact your bank to block your card and secure your account.",
            "Please update your account profile to use the new settings.",
            "Security training: attackers may say your account will be blocked unless you verify your details.",
        )
        for body in negatives:
            with self.subTest(body=body[:45]):
                self.assertFalse(
                    security_analysis._has_contextual_coercive_account_action(body)
                )

        self.assertEqual(
            self._route(
                "Account settings", negatives[1], p3="phishing",
            )["classification"],
            "Safe",
        )

        promotional = self._route(
            "Optional account upgrade",
            "Explore the optional premium plan and upgrade if you want more storage. The current account remains available.",
            p3="phishing",
        )
        self.assertNotEqual(
            promotional["routing_reason_code"],
            "ROUTE_POC3_COERCIVE_ACCOUNT_ACTION_REVIEW",
        )

        otp = self._route(
            "Your sign-in code",
            "Use code 482193 to finish signing in. We will never ask you to share this code.",
            p3="phishing",
        )
        self.assertNotEqual(
            otp["routing_reason_code"],
            "ROUTE_POC3_COERCIVE_ACCOUNT_ACTION_REVIEW",
        )

    def test_review_only_signals_preserve_confirmed_phishing_and_poc2_spam_priority(self):
        review_text = "Please provide your account details to restore access."
        phishing_context = {
            "poc3_rules": [{"id": "POC3_R5", "reason": "confirmed malicious evidence"}],
            "sender_indicators": [], "urls": [],
            "authentication": {"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"},
        }
        self.assertEqual(
            self._route(review_text, "", context=phishing_context)["classification"],
            "Phishing",
        )
        spam_result = self._route(
            "Account notice", review_text,
            p2={
                "prediction": "spam", "final_prediction": "spam", "raw_prediction": "spam",
                "rule_applied": True, "rule_code": "DECEPTIVE_PRIZE_REWARD_CLAIM",
                "spam_evidence": {
                    "unsolicited_intent": True, "promotional_offer": True,
                    "call_to_action": True, "bulk_distribution": True,
                },
            },
        )
        self.assertEqual(spam_result["classification"], "Spam")


class POC3FinancialDeceptionRuleTests(unittest.TestCase):
    @staticmethod
    def route(subject, body, *, p3="legitimate"):
        return security_analysis.classify_email({
            "poc2_result": {
                "prediction": "non-spam", "final_prediction": "non-spam",
                "raw_prediction": "non-spam", "rule_applied": False,
                "spam_evidence": {
                    "unsolicited_intent": False, "promotional_offer": False,
                    "call_to_action": False, "bulk_distribution": False,
                },
            },
            "poc3_result": {"prediction": p3, "decision_score": -0.4},
            "subject": subject,
            "body": body,
            "security_context": {
                "poc3_rules": [], "sender_indicators": [], "urls": [],
                "authentication": {"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"},
                "all_destinations_align": True, "risk_score": 0,
                "risk_level": "low", "security_risk_points": 0,
            },
        })

    def test_deceptive_financial_solicitation_confirms_phishing_without_ml_support(self):
        body = (
            "Unrecorded inheritance funds were diverted. Please use your name to act as "
            "the next of kin, claim the proceeds, and provide your bank account number."
        )
        self.assertTrue(security_analysis._poc3_deceptive_financial_solicitation(body))
        result = self.route("Confidential transfer arrangement", body)
        self.assertEqual(result["classification"], "Phishing")
        self.assertEqual(result["routing_reason_code"], "ROUTE_CONFIRMED_FINANCIAL_DECEPTION")

    def test_false_beneficiary_request_is_detected(self):
        body = "Act as the next-of-kin and claim the inheritance funds into your account."
        self.assertTrue(security_analysis._poc3_deceptive_financial_solicitation(body))
        self.assertEqual(self.route("Inheritance claim", body)["classification"], "Phishing")

    def test_legitimate_banking_transaction_is_excluded(self):
        body = "Transaction confirmation: your bank account was credited INR 2,500. Payment reference TX-482910."
        self.assertFalse(security_analysis._poc3_deceptive_financial_solicitation(body))
        self.assertEqual(self.route("Transaction confirmation", body)["classification"], "Safe")

    def test_ordinary_business_correspondence_is_not_financial_deception(self):
        body = (
            "Please review the project budget and quarterly forecast before our meeting. "
            "The finance team will discuss the planned allocation with the client."
        )
        self.assertFalse(security_analysis._poc3_deceptive_financial_solicitation(body))
        self.assertEqual(self.route("Project budget review", body)["classification"], "Safe")

    def test_negated_security_warning_does_not_trigger_financial_deception(self):
        body = (
            "We will never ask you to provide bank details or account numbers. "
            "This warning explains how to keep your account information private."
        )
        self.assertFalse(security_analysis._poc3_deceptive_financial_solicitation(body))
        self.assertEqual(self.route("Protect your financial details", body)["classification"], "Safe")

    def test_financial_deception_recognizes_possessive_name_beneficiary_grammar(self):
        body = (
            "An abandoned inheritance deposit is waiting. His name shall be used as the next of kin. "
            "Please receive the funds in your bank account and claim the share."
        )
        self.assertTrue(security_analysis._poc3_deceptive_financial_solicitation(body))
        result = self.route("Confidential inheritance", body)
        self.assertEqual(result["classification"], "Phishing")
        self.assertEqual(result["routing_reason_code"], "ROUTE_CONFIRMED_FINANCIAL_DECEPTION")

    def test_financial_deception_recognizes_undisclosed_funds_with_recipient_action(self):
        body = (
            "I decided to undisclose these funds to the authorities. Please receive the inheritance "
            "in your bank account for investment and compensation."
        )
        self.assertTrue(security_analysis._poc3_deceptive_financial_solicitation(body))
        self.assertEqual(self.route("Funds for investment", body)["classification"], "Phishing")

    def test_registration_safe_purpose_requires_specific_onboarding_context(self):
        purpose = (
            "Complete your driver registration. Your application reference is APP-482910 "
            "and your profile is pending."
        )
        self.assertTrue(
            security_analysis._poc3_legitimate_registration_purpose(purpose, False)
        )
        self.assertFalse(
            security_analysis._poc3_legitimate_registration_purpose(
                "Your application is ready. Follow the next steps for your account.", False
            )
        )
        self.assertFalse(
            security_analysis._poc3_legitimate_registration_purpose(
                "Complete your driver registration. It is pending at 15:99.", False
            )
        )
        self.assertTrue(
            security_analysis._poc3_legitimate_registration_purpose(
                "Complete your courier onboarding. Your profile is pending at 14:30 on 10/12/2026.",
                False,
            )
        )

    def test_narrow_financial_action_review_requires_all_contextual_gates(self):
        suspicious_body = (
            "I got your contact from the directory. Please receive the abandoned funds "
            "in your bank account. You will receive a 20% commission; keep the transfer confidential."
        )
        self.assertTrue(
            security_analysis._poc3_unresolved_financial_action_review(suspicious_body)
        )
        reviewed = self.route("Investment assistance", suspicious_body, p3="phishing")
        self.assertEqual(reviewed["classification"], "Review")
        self.assertEqual(
            reviewed["routing_reason_code"],
            "ROUTE_POC3_UNRESOLVED_FINANCIAL_ACTION_REVIEW",
        )

        routine_transaction = (
            "Transaction confirmation: your bank account was credited INR 2,500. "
            "Payment reference TX-482910."
        )
        self.assertFalse(
            security_analysis._poc3_unresolved_financial_action_review(routine_transaction)
        )
        safe_transaction = self.route(
            "Bank transaction confirmation", routine_transaction, p3="phishing"
        )
        self.assertEqual(safe_transaction["classification"], "Safe")
        self.assertEqual(
            safe_transaction["routing_reason_code"],
            "CLASSIFY_PRIMARY_FINANCIAL_CONTEXT",
        )

        confirmed_body = (
            "Your name shall be used as next of kin for the inheritance. "
            "Receive the diverted funds into your account."
        )
        self.assertFalse(
            security_analysis._poc3_unresolved_financial_action_review(confirmed_body)
        )
        confirmed = self.route("Inheritance transfer", confirmed_body, p3="phishing")
        self.assertEqual(confirmed["classification"], "Phishing")


class POC3R4SensitiveInformationEvidenceTests(unittest.TestCase):
    """Permanent regression coverage for the approved R4 evidence change."""

    @classmethod
    def setUpClass(cls):
        fixture_path = (
            Path(__file__).parents[1]
            / "src/pages/sir_poc_standalone_v2/poc3_candidate_runs/original_vs_corrected_20261203T170613Z/fixtures/synthetic_40_labeled_fixtures.json"
        )
        cls.fixtures = {
            row["fixture_id"]: row
            for row in json.loads(fixture_path.read_text(encoding="utf-8"))
        }

    def test_affirmative_sensitive_request_is_detected(self):
        result = security_analysis.assess_sensitive_information_context(
            subject="Account action required",
            body="Please enter your current password to continue.",
        )
        self.assertTrue(result["request_detected"])
        self.assertEqual(result["reason"], "AFFIRMATIVE_SENSITIVE_REQUEST")

    def test_completed_password_change_is_not_a_request(self):
        row = self.fixtures["SYN-036"]
        result = security_analysis.assess_sensitive_information_context(
            subject=row["subject"], body=row["body"]
        )
        self.assertFalse(result["request_detected"])
        self.assertTrue(result["completed_event"])
        self.assertTrue(result["protective_guidance"])
        self.assertEqual(result["request_meaning"], "COMPLETED_EVENT")
        self.assertFalse(security_analysis._has_contextual_affirmative_sensitive_information_request(
            f'{row["subject"]}\n{row["body"]}'
        ))
        analysis = security_analysis.analyze_email(row)
        self.assertEqual(analysis["classification"], "Safe")

    def test_protective_instruction_is_not_a_request(self):
        result = security_analysis.assess_sensitive_information_context(
            subject="Account safety",
            body="Never reply with your password or one-time code.",
        )
        self.assertFalse(result["request_detected"])
        self.assertTrue(result["protective_guidance"])

    def test_nonprotective_do_not_phrase_does_not_suppress_request(self):
        result = security_analysis.assess_sensitive_information_context(
            subject="New device detected",
            body="We do not recognize this device. Enter your password to continue.",
        )
        self.assertTrue(result["request_detected"])
        self.assertFalse(result["protective_guidance"])

    def test_ordinary_otp_warning_is_not_escalated(self):
        row = self.fixtures["SYN-021"]
        result = security_analysis.assess_sensitive_information_context(
            subject=row["subject"], body=row["body"]
        )
        self.assertFalse(result["request_detected"])
        analysis = security_analysis.analyze_email(row)
        self.assertEqual(analysis["classification"], "Safe")
        self.assertNotIn("POC3_OTP_HARVESTING", {r["id"] for r in analysis.get("poc3_rules", [])})

    def test_request_and_completed_event_conflict_is_uncertain(self):
        result = security_analysis.assess_sensitive_information_context(
            subject="Password update",
            body="Please submit your password. The password change was completed.",
        )
        self.assertTrue(result["uncertain"])
        self.assertEqual(result["reason"], "REQUEST_CONTEXT_CONFLICT")
        self.assertFalse(result["request_detected"])

    def test_incomplete_content_is_unknown(self):
        result = security_analysis.assess_sensitive_information_context(content_unavailable=True)
        self.assertTrue(result["uncertain"])
        self.assertEqual(result["reason"], "CONTENT_UNAVAILABLE")

    def test_completed_event_does_not_erase_independent_concern(self):
        result = security_analysis.assess_sensitive_information_context(
            subject="Password change completed",
            body="The change you initiated is complete.",
            authentication={"spf": "fail", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown"},
        )
        self.assertTrue(result["completed_event"])
        self.assertFalse(result["request_detected"])
        self.assertFalse(result["independent_security_concern"])

    def test_existing_r4_confirmations_are_preserved(self):
        for fixture_id in ("SYN-001", "SYN-005"):
            with self.subTest(fixture_id=fixture_id):
                result = security_analysis.analyze_email(self.fixtures[fixture_id])
                rule_ids = {item["id"] for item in result.get("poc3_rules", [])}
                self.assertIn("POC3_R4", rule_ids)
                self.assertEqual(result["classification"], "Phishing")

    def test_sensitive_request_evidence_does_not_add_an_automatic_r4_override(self):
        row = self.fixtures["SYN-002"]
        context = security_analysis.assess_sensitive_information_context(
            subject=row["subject"], body=row["body"],
            authentication=security_analysis._authentication(
                row.get("headers") or {}, security_analysis._domain(row.get("sender", ""))
            ),
        )
        self.assertTrue(context["request_detected"])
        self.assertTrue(context["independent_security_concern"])
        result = security_analysis.analyze_email(row)
        self.assertNotIn("POC3_R4", {r["id"] for r in result.get("poc3_rules", [])})

    def test_r4_evidence_helper_does_not_assign_verdict(self):
        context = security_analysis.assess_sensitive_information_context(
            subject="Account update", body="Please submit your password to continue."
        )
        self.assertEqual(security_analysis.evaluate_r4(context, False)["status"], "CONTEXTUAL_ASSESSMENT_REQUIRED")
        self.assertEqual(security_analysis.evaluate_r4(context, True)["status"], "CONFIRMED_EVIDENCE")

    def test_coercive_account_action_uses_existing_r4_gate(self):
        row = self.fixtures["SYN-011"]
        result = security_analysis.analyze_email(row)
        rule_ids = {item["id"] for item in result.get("poc3_rules", [])}
        self.assertIn("POC3_R4", rule_ids)


if __name__ == "__main__":
    unittest.main()
