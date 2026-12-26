from __future__ import annotations

import hashlib
import importlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


class POC3AuthoritativeEndpointTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="phishsense-poc3-route-test-")
        base = Path(cls.temp.name)
        auth_db = base / "auth.sqlite3"
        mail_db = base / "mail.sqlite3"
        token_db = base / "tokens.sqlite3"
        auth_db.touch()

        # Import and redirect database configuration before importing the Flask
        # application. No project or production database is opened by this test.
        database = importlib.import_module("database")
        database.DATABASE_URL = ""
        database.AUTH_DB_PATH = str(auth_db)
        database.MAIL_DB_PATH = str(mail_db)
        os.environ["DATABASE_URL"] = ""
        os.environ["AUTH_DB_PATH"] = str(auth_db)
        os.environ["MAIL_DB_PATH"] = str(mail_db)
        os.environ["FLASK_SECRET_KEY"] = "offline-test-secret-" + "x" * 40

        auth_api = importlib.import_module("auth_api")
        auth_api.AUTH_DB_PATH = str(auth_db)
        gmail_oauth = importlib.import_module("gmail_oauth")
        gmail_oauth.TOKEN_DB = str(token_db)
        cls.server = importlib.import_module("backend_server")
        cls.server.THREAT_HISTORY_DB = str(base / "threats.sqlite3")
        cls.server.FEEDBACK_DB = str(base / "feedback.sqlite3")
        cls.client = cls.server.app.test_client()

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_endpoint_keeps_raw_poc3_separate_from_authoritative_final_folder(self):
        raw = {
            "prediction": "phishing",
            "raw_prediction": "phishing",
            "decision_score": 0.12,
            "confidence": None,
        }
        for final in ("Safe", "Spam", "Review", "Phishing"):
            with self.subTest(final=final), \
                 patch.object(self.server, "analyze_email", return_value={
                     "classification": final,
                     "inbox_tab": {"Safe": "Primary", "Spam": "Spam", "Review": "Review", "Phishing": "Phishing"}[final],
                     "routing_reason_code": "TEST_ROUTING_REASON",
                     "routing_explanation": "Synthetic test route.",
                     "ml": {"phishing": raw},
                     "poc3_rules": [],
                     "poc3_security": {"transaction_review_applied": False},
                 }) as analyzer, \
                 patch.object(self.server, "load_security_model", return_value=({
                     "decision_threshold": -0.07049747833462386
                 }, None)) as model_loader:
                response = self.client.post("/api/poc3/detect", json={
                    "subject": "Synthetic offline test",
                    "sender": "notice@example.test",
                    "body": "Harmless synthetic content.",
                })

            self.assertEqual(response.status_code, 200)
            payload = response.get_json()
            self.assertEqual(payload["prediction"], 1)
            self.assertEqual(payload["label"], "Phishing")
            self.assertEqual(payload["classification"], final)
            self.assertEqual(payload["final_classification"], final)
            self.assertEqual(payload["routing_reason_code"], "TEST_ROUTING_REASON")
            analyzer.assert_called_once()
            model_loader.assert_called_once_with("phishing_detector_mary.pkl")


    def test_selected_models_and_thresholds_match_validated_artifacts(self):
        from src.pages.poc2_selected_model import DECISION_THRESHOLD, MODEL_PATH, REVIEW_BAND

        self.assertTrue(self.server.PHISHING_MODEL_PATH.endswith("phishing_detector_mary.pkl"))
        self.assertEqual(
            hashlib.sha256(Path(self.server.PHISHING_MODEL_PATH).read_bytes()).hexdigest(),
            "0a50de3ccd899a9a9ac35dd5312a0c4a95f49c10799e5c86d8a0570268783108",
        )
        self.assertEqual(
            hashlib.sha256(Path(MODEL_PATH).read_bytes()).hexdigest(),
            "cbcf157f32c65a7cbd47f1084bc35b9a235f76a507af9a863aa68c92974de441",
        )
        self.assertEqual(DECISION_THRESHOLD, 0.0)
        self.assertEqual(REVIEW_BAND, 0.30)
        bundle, error = self.server.load_security_model("phishing_detector_mary.pkl")
        self.assertIsNone(error)
        self.assertAlmostEqual(bundle["decision_threshold"], -0.07049747833462386, places=14)

    def test_real_analyzer_endpoints_return_the_same_final_folder(self):
        payload = {
            "subject": "Office maintenance schedule",
            "sender": "Operations <notice@sender.example.test>",
            "receiver": "",
            "body": "The office will be closed Friday for scheduled maintenance.",
            "headers": {},
        }
        with patch.object(self.server, "authenticated_mail_user", return_value="offline-qa-user"):
            poc3_response = self.client.post("/api/poc3/detect", json=payload)
            combined_response = self.client.post("/api/security/analyze", json=payload)

        self.assertEqual(poc3_response.status_code, 200)
        self.assertEqual(combined_response.status_code, 200)
        poc3_payload = poc3_response.get_json()
        combined_payload = combined_response.get_json()["result"]
        self.assertEqual(poc3_payload["classification"], combined_payload["classification"])
        self.assertEqual(poc3_payload["routing_reason_code"], combined_payload["routing_reason_code"])
        self.assertEqual(poc3_payload["prediction"], int(combined_payload["ml"]["phishing"]["raw_prediction"] == "phishing"))
        self.assertEqual(poc3_payload["decision_score"], combined_payload["ml"]["phishing"]["decision_score"])

    def test_endpoint_returns_pending_for_invalid_final_classification(self):
        with patch.object(self.server, "analyze_email", return_value={
            "classification": "Suspicious",
            "ml": {"phishing": {"prediction": "legitimate", "raw_prediction": "legitimate"}},
            "poc3_rules": [],
        }), patch.object(self.server, "load_security_model", return_value=({
            "decision_threshold": -0.07049747833462386
        }, None)):
            response = self.client.post("/api/poc3/detect", json={
                "subject": "Synthetic offline test", "body": "Harmless content."
            })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["classification"], "Pending")
        self.assertEqual(response.get_json()["label"], "Safe")

    def test_endpoint_marks_model_failure_unavailable(self):
        with patch.object(self.server, "analyze_email", return_value={
            "classification": "Safe",
            "ml": {"phishing": {"prediction": "unavailable", "raw_prediction": "unavailable"}},
        }), patch.object(self.server, "load_security_model", return_value=(None, "missing")):
            response = self.client.post("/api/poc3/detect", json={
                "subject": "Synthetic offline test", "body": "Harmless content."
            })
        self.assertEqual(response.status_code, 503)
        self.assertFalse(response.get_json()["success"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
