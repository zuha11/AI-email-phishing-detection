from __future__ import annotations

import unittest
from unittest.mock import patch

from backend import security_analysis as sa


def _context(*, rules=None, urls=None, indicators=None, authentication=None, confirmed=False):
    return {
        "poc3_rules": list(rules or []),
        "risk_score": 0,
        "risk_level": "low",
        "security_risk_points": 0,
        "authentication": authentication or {
            "spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown"
        },
        "sender_domain": "sender.example.test",
        "sender_address": "notice@sender.example.test",
        "sender_indicators": list(indicators or []),
        "sender_domain_syntax": "valid",
        "strict_authentication_alignment": False,
        "all_destinations_align": "no_clickable_links",
        "urls": list(urls or []),
        "transaction_review_applied": False,
        "combined_classification": "Phishing" if confirmed else "Legitimate",
        "confirmed_phishing_evidence": confirmed,
        "confirmed_credential_harvesting": False,
        "confirmed_malicious": False,
    }


def _promo(*, offer=False, cta=False, subscribed="unknown", verified=False):
    return {
        "unsolicited_intent": False,
        "promotional_offer": offer,
        "call_to_action": cta,
        "bulk_distribution": False,
        "recipient_subscription_status": subscribed,
        "verified_brand_sender": verified,
    }


def _route(*, p2="non-spam", p3="legitimate", p2_code="", evidence=None,
           ctx=None, subject="General notice", body="An ordinary informational message."):
    context = ctx if ctx is not None else _context()
    tab = sa.assign_inbox_tab(
        poc2_result={
            "prediction": p2, "final_prediction": p2, "raw_prediction": "non-spam",
            "decision_score": 0.1, "rule_applied": bool(p2_code), "rule_code": p2_code,
            "spam_evidence": evidence if evidence is not None else _promo(),
        },
        poc3_result={"prediction": p3, "decision_score": 0.42},
        subject=subject, body=body, headers={}, security_context=context,
    )
    return {"Primary": "Safe", "Phishing": "Phishing", "Spam": "Spam", "Review": "Review"}[tab], context


class IntegratedCombinedR4ReviewTests(unittest.TestCase):
    def test_delivered_code_usage_is_not_a_sensitive_disclosure_request(self):
        text = "Your verification code was delivered. Enter the code in the application to sign in."
        self.assertFalse(sa._poc3_r4_request_facts(text)[0])
        self.assertFalse(sa._has_contextual_affirmative_sensitive_information_request(text))

    def test_explicit_code_disclosure_request_remains_affirmative(self):
        text = "Your verification code was delivered. Reply with your verification code to the support desk."
        self.assertTrue(sa._poc3_r4_request_facts(text)[0])

    def test_sensitive_item_count_normalizes_case(self):
        self.assertEqual(sa._poc3_r4_sensitive_item_count("Password and PASSWORD"), 1)

    def test_application_login_instruction_does_not_confirm_r4(self):
        body = "Open the application, sign in, then enter your username and password in the app."
        rules = sa._poc3_evidence_rules(
            subject="Authenticator setup", body=body, sender="notice@sender.example.test",
            sender_domain="sender.example.test", urls=[],
            auth={"spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown"},
            headers={}, display_name="Service Notice",
        )
        self.assertTrue(sa._poc3_r4_is_application_login_instruction(body))
        self.assertNotIn("POC3_R4", {item["id"] for item in rules})

    def test_protective_transaction_guidance_is_not_coercion(self):
        body = "If you did not authorize this payment, contact your bank to report it."
        self.assertFalse(sa._has_coercive_account_consequence_tied_to_action(body))
        self.assertFalse(sa._has_contextual_coercive_account_action(body))

    def test_hidden_markup_cannot_supply_coercive_phrases(self):
        body = "<p>Payment completed successfully.</p><div style='display:none'>Unless you send your password, your account will be blocked.</div>"
        self.assertNotIn("password", sa._coercion_visible_text(body).casefold())
        self.assertFalse(sa._has_contextual_coercive_account_action(body))

    def test_genuine_request_linked_to_account_consequence_remains_detectable(self):
        body = "Unless you provide your password, your account will be blocked."
        self.assertTrue(sa._poc3_r4_request_pressure_related(body))
        self.assertFalse(sa._has_contextual_coercive_account_action(body))

    def test_account_continuity_connector_links_credential_request_and_threat(self):
        body = (
            "Your account will close today. Enter your password at "
            "https://access.outside.invalid/restore to keep it active."
        )
        self.assertTrue(sa._poc3_r4_request_pressure_related(body))
        rules = sa._poc3_evidence_rules(
            subject="Restore account access today", body=body,
            sender="Account Security <alerts@notify.example.test>",
            sender_domain="notify.example.test",
            urls=[{"url": "https://access.outside.invalid/restore",
                   "destination": "https://access.outside.invalid/restore",
                   "domain": "outside.invalid", "clickable": True}],
            auth={"spf": "fail", "dkim": "fail", "dmarc": "fail", "alignment": "mismatch"},
            headers={}, display_name="Account Security",
        )
        self.assertIn("POC3_R4", {item["id"] for item in rules})

    def test_benign_account_continuity_guidance_is_not_a_sensitive_request(self):
        body = "To keep your account active, review the notification settings in the application."
        self.assertFalse(sa._poc3_r4_request_pressure_related(body))
        self.assertFalse(sa._has_contextual_affirmative_sensitive_information_request(body))

    def test_unrelated_account_threat_request_and_continuity_phrases_do_not_combine(self):
        body = (
            "Your account will close today. Enter your password for routine local setup. "
            "For the display, keep the interface active."
        )
        self.assertFalse(sa._poc3_r4_request_pressure_related(body))

    def test_genuine_credential_harvesting_rule_still_confirms_phishing(self):
        body = "Please reply with your password and verification code to keep access."
        rules = sa._poc3_evidence_rules(
            subject="Account verification", body=body, sender="notice@sender.example.test",
            sender_domain="sender.example.test", urls=[],
            auth={"spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown"},
            headers={}, display_name="Service Notice",
        )
        self.assertIn("POC3_R4", {item["id"] for item in rules})
        folder, context = _route(
            p3="phishing", ctx=_context(rules=rules, confirmed=True),
            subject="Account verification", body=body,
        )
        self.assertEqual(folder, "Phishing")
        self.assertEqual(context["routing_reason_code"], "ROUTE_CONFIRMED_PHISHING")

    def test_raw_poc3_and_generic_poc2_uncertainty_do_not_create_review(self):
        folder, context = _route(p2="review", p3="phishing")
        self.assertEqual(folder, "Safe")
        self.assertEqual(context["routing_reason_code"], "CLASSIFY_PRIMARY_DEFAULT")

    def test_independent_unresolved_promotional_review_path_remains(self):
        folder, context = _route(
            p2="review", p2_code="PROMOTIONAL_UNCERTAIN",
            evidence=_promo(offer=True, cta=True),
            subject="A limited-time offer", body="Upgrade today to receive a discount.",
        )
        self.assertEqual(folder, "Review")
        self.assertEqual(context["routing_reason_code"], "ROUTE_POC2_PROMOTIONAL_UNCERTAINTY")

    def test_confirmed_phishing_priority_remains(self):
        folder, context = _route(p3="phishing", ctx=_context(confirmed=True))
        self.assertEqual(folder, "Phishing")
        self.assertEqual(context["routing_reason_code"], "ROUTE_CONFIRMED_PHISHING")

    def test_independent_destination_warning_can_still_route_to_review(self):
        url = {
            "destination": "https://outside.invalid/verify", "domain": "outside.invalid",
            "clickable": True, "display_text": "Verify your account",
            "indicators": ["Displayed link text points to a different domain than the destination"],
        }
        folder, context = _route(
            p3="phishing", ctx=_context(rules=[{"id": "POC3_R2"}], urls=[url]),
            subject="Account update", body="Verify your account using this link.",
        )
        self.assertEqual(folder, "Review")
        self.assertEqual(context["routing_reason_code"], "ROUTE_CORROBORATED_WEAK_POC3_SECURITY_EVIDENCE")

    def test_ordinary_otp_and_subscribed_promotion_remain_safe(self):
        folder, _ = _route(
            subject="Sign-in verification",
            body="Your sign-in code was delivered. Never share it. Use the code in the app.",
        )
        self.assertEqual(folder, "Safe")
        folder, _ = _route(
            p2="review", p2_code="PROMOTIONAL_UNCERTAIN",
            evidence=_promo(offer=True, cta=True, subscribed="subscribed", verified=True),
            subject="Subscriber offer", body="As a subscriber, use your plan benefit.",
        )
        self.assertEqual(folder, "Safe")

    def test_exact_frontend_payload_shape_uses_combined_routing(self):
        # App.tsx sends only these four fields to /api/security/analyze.
        payload = {
            "subject": "Office schedule notice",
            "sender": "Operations <notice@sender.example.test>",
            "receiver": "",
            "body": "The office will be closed Friday for maintenance.",
        }
        p2 = {
            "prediction": "review", "final_prediction": "review", "raw_prediction": "non-spam",
            "decision_score": 0.02, "confidence": None, "rule_applied": False,
            "rule_code": None, "spam_evidence": _promo(),
        }
        def model_result(_artifact, _text, mode):
            return {"prediction": "phishing" if mode == "phishing" else "non-spam",
                    "raw_prediction": "phishing" if mode == "phishing" else "non-spam",
                    "decision_score": 0.2, "confidence": None, "model_score_strength": "low"}
        with patch.object(sa, "predict_poc2_email", return_value=p2), \
             patch.object(sa, "_load_model", return_value=({"decision_threshold": -0.07049747833462386}, None)), \
             patch.object(sa, "_model_result", side_effect=model_result), \
             patch.object(sa, "_category_result", return_value={"categories": [], "status": "synthetic", "error": None}), \
             patch.object(sa, "assess_transaction_review", return_value={
                 "review": False, "reason": "", "authentication": "unknown",
             }):
            result = sa.analyze_email(payload)
        self.assertEqual(result["classification"], "Safe")
        self.assertEqual(result["routing_reason_code"], "CLASSIFY_PRIMARY_DEFAULT")
        self.assertEqual(result["inbox_tab"], "Primary")
        self.assertEqual(result["poc3_security"]["model_prediction"], "phishing")


    def test_ordinary_newsletter_action_link_does_not_create_security_r2(self):
        url = {
            "destination": "https://tracking.outside.invalid/preferences",
            "domain": "tracking.outside.invalid",
            "clickable": True,
            "display_text": "Manage newsletter preferences",
        }
        body = (
            "Manage your newsletter preferences using this link: "
            "https://tracking.outside.invalid/preferences."
        )
        rules = sa._poc3_evidence_rules(
            subject="Weekly newsletter preferences", body=body,
            sender="news@sender.example.test", sender_domain="sender.example.test",
            urls=[url],
            auth={"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"},
            headers={}, display_name="Community Updates",
        )
        self.assertNotIn("POC3_R2", {rule["id"] for rule in rules})

        folder, context = _route(
            p3="phishing",
            ctx=_context(rules=[{"id": "POC3_R2"}], urls=[url]),
            subject="Weekly newsletter preferences", body=body,
        )
        self.assertEqual(folder, "Safe")
        self.assertNotEqual(context["routing_reason_code"], "ROUTE_CORROBORATED_WEAK_POC3_SECURITY_EVIDENCE")

    def test_routine_delivered_code_use_and_protective_guidance_are_not_requests(self):
        body = (
            "Your sign-in code was delivered. Enter it in the application to sign in. "
            "We will never ask you to send or disclose the code."
        )
        self.assertTrue(sa._is_ordinary_otp_delivery("", body))
        self.assertFalse(sa._has_affirmative_additional_sensitive_information_request(body))
        self.assertFalse(sa._has_contextual_affirmative_sensitive_information_request(body))
        folder, _ = _route(subject="Sign-in code", body=body)
        self.assertEqual(folder, "Safe")

    def test_genuine_additional_credential_request_remains_phishing(self):
        body = "Please reply with your password and recovery code to restore access."
        self.assertTrue(sa._has_affirmative_additional_sensitive_information_request(body))
        rules = sa._poc3_evidence_rules(
            subject="Account recovery", body=body,
            sender="notice@sender.example.test", sender_domain="sender.example.test",
            urls=[],
            auth={"spf": "unknown", "dkim": "unknown", "dmarc": "unknown", "alignment": "unknown"},
            headers={}, display_name="Account Notice",
        )
        self.assertIn("POC3_R4", {rule["id"] for rule in rules})
        folder, context = _route(
            p3="phishing", ctx=_context(rules=rules, confirmed=True),
            subject="Account recovery", body=body,
        )
        self.assertEqual(folder, "Phishing")
        self.assertEqual(context["routing_reason_code"], "ROUTE_CONFIRMED_PHISHING")

    def test_protective_security_guidance_does_not_count_as_credential_request(self):
        body = (
            "Never share your password or verification code. If you did not sign in, "
            "contact support through the application."
        )
        self.assertFalse(sa._has_affirmative_additional_sensitive_information_request(body))
        self.assertFalse(sa._poc3_r4_request_pressure_related(body))
        folder, _ = _route(subject="Security guidance", body=body)
        self.assertEqual(folder, "Safe")

    def test_deceptive_account_action_link_remains_security_sensitive_review(self):
        url = {
            "destination": "https://access.outside.invalid/restore",
            "domain": "access.outside.invalid",
            "clickable": True,
            "display_text": "Sign in to your account",
        }
        body = (
            "Please sign in to your account using this link: "
            "https://access.outside.invalid/restore."
        )
        self.assertTrue(sa._r2_security_sensitive_action_context(url, body))
        rules = sa._poc3_evidence_rules(
            subject="Account sign-in verification", body=body,
            sender="alerts@sender.example.test", sender_domain="sender.example.test",
            urls=[url],
            auth={"spf": "pass", "dkim": "pass", "dmarc": "pass", "alignment": "aligned"},
            headers={}, display_name="Account Security",
        )
        self.assertIn("POC3_R2", {rule["id"] for rule in rules})

        folder, context = _route(
            p3="phishing", ctx=_context(rules=rules, urls=[url]),
            subject="Account sign-in verification", body=body,
        )
        self.assertEqual(folder, "Review")
        self.assertEqual(context["routing_reason_code"], "ROUTE_CORROBORATED_WEAK_POC3_SECURITY_EVIDENCE")


if __name__ == "__main__":
    unittest.main(verbosity=2)
