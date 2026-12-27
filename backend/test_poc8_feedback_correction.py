from __future__ import annotations

import importlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


class POC8FeedbackCorrectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="phishsense-poc8-feedback-test-")
        base = Path(cls.temp.name)
        auth_db = base / "auth.sqlite3"
        auth_db.touch()
        os.environ["DATABASE_URL"] = ""
        os.environ["AUTH_DB_PATH"] = str(auth_db)
        os.environ["MAIL_DB_PATH"] = str(base / "mail.sqlite3")
        os.environ["FLASK_SECRET_KEY"] = "isolated-poc8-test-secret-" + "x" * 40
        database = importlib.import_module("database")
        database.DATABASE_URL = ""
        database.AUTH_DB_PATH = str(auth_db)
        database.MAIL_DB_PATH = str(base / "mail.sqlite3")
        auth_api = importlib.import_module("auth_api")
        auth_api.AUTH_DB_PATH = str(auth_db)
        gmail_oauth = importlib.import_module("gmail_oauth")
        gmail_oauth.TOKEN_DB = str(base / "tokens.sqlite3")
        cls.server = importlib.import_module("backend_server")
        cls.server.FEEDBACK_DB = str(base / "feedback.sqlite3")
        cls.client = cls.server.app.test_client()
        cls.email_data = {
            "id": "message-synthetic-1",
            "sender": "Example Service",
            "address": "service@example.test",
            "subject": "Synthetic account notice",
            "bodyText": "This harmless synthetic message contains no credentials.",
            "bodyHtml": "<p>This harmless synthetic message contains no credentials.</p>",
            "headers": {"list-id": "example.test"},
        }

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def setUp(self):
        conn = self.server.feedback_connection()
        try:
            conn.execute("DELETE FROM user_classification_feedback")
            conn.execute("DELETE FROM user_classification_corrections")
            conn.commit()
        finally:
            conn.close()

    def submit(self, *, classification="PHISHING", feedback_type="NOT_HELPFUL", report=True):
        with patch.object(self.server, "authenticated_mail_user", return_value="user-a"), \
             patch.object(self.server, "fetch_email_content_for_user", return_value=self.email_data), \
             patch.object(self.server, "analyze_email", return_value={"classification": "SAFE"}) as analyzer:
            response = self.client.post("/api/feedback", json={
                "email_id": self.email_data["id"],
                "classification": classification,
                "feedback_type": feedback_type,
                "report_incorrect": report,
            })
        return response, analyzer

    def test_safe_reassessment_persists_account_scoped_correction(self):
        response, analyzer = self.submit()
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["correction"]["status"], "CORRECTED_SAFE")
        self.assertTrue(payload["correction"]["applied"])
        self.assertEqual(payload["correction"]["classification"], "Safe")
        self.assertEqual(payload["correction"]["email_id"], self.email_data["id"])
        self.assertEqual(analyzer.call_count, 1)
        analyzer_payload = analyzer.call_args.args[0]
        self.assertEqual(analyzer_payload["subject"], self.email_data["subject"])
        self.assertEqual(analyzer_payload["body"], self.email_data["bodyText"])

        conn = self.server.feedback_connection()
        try:
            row = conn.execute(
                "SELECT user_id, email_id, corrected_classification, content_fingerprint FROM user_classification_corrections"
            ).fetchone()
        finally:
            conn.close()
        self.assertEqual(row["user_id"], "user-a")
        self.assertEqual(row["email_id"], self.email_data["id"])
        self.assertEqual(row["corrected_classification"], "SAFE")
        self.assertEqual(len(row["content_fingerprint"]), 64)

    def test_threat_result_is_not_overridden_and_does_not_persist_safe(self):
        with patch.object(self.server, "authenticated_mail_user", return_value="user-a"), \
             patch.object(self.server, "fetch_email_content_for_user", return_value=self.email_data), \
             patch.object(self.server, "analyze_email", return_value={"classification": "PHISHING"}):
            response = self.client.post("/api/feedback", json={
                "email_id": self.email_data["id"],
                "classification": "PHISHING",
                "feedback_type": "NOT_HELPFUL",
                "report_incorrect": True,
            })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["correction"]["status"], "SECURITY_CLASSIFICATION_RETAINED")
        self.assertFalse(response.get_json()["correction"]["applied"])
        self.assertIn("existing classification was retained", response.get_json()["message"])
        conn = self.server.feedback_connection()
        try:
            count = conn.execute("SELECT COUNT(*) FROM user_classification_corrections").fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(count, 0)

    def test_analyzer_failure_keeps_existing_classification(self):
        with patch.object(self.server, "authenticated_mail_user", return_value="user-a"), \
             patch.object(self.server, "fetch_email_content_for_user", return_value=self.email_data), \
             patch.object(self.server, "analyze_email", side_effect=RuntimeError("synthetic analyzer failure")):
            response = self.client.post("/api/feedback", json={
                "email_id": self.email_data["id"],
                "classification": "SPAM",
                "feedback_type": "NOT_HELPFUL",
                "report_incorrect": True,
            })
        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual(result["correction"]["status"], "REASSESSMENT_FAILED")
        self.assertFalse(result["correction"]["applied"])
        self.assertEqual(result["correction"]["classification"], "Spam")
        self.assertIn("existing classification was retained", result["message"])

    def test_helpful_feedback_does_not_reassess_or_correct(self):
        response, analyzer = self.submit(feedback_type="HELPFUL", report=False)
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.get_json()["correction"])
        analyzer.assert_not_called()

    def test_not_helpful_without_correction_saves_feedback_without_reassessment(self):
        response, analyzer = self.submit(
            feedback_type="NOT_HELPFUL",
            report=False,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.get_json()["correction"])
        analyzer.assert_not_called()

        conn = self.server.feedback_connection()
        try:
            row = conn.execute(
                "SELECT user_id, email_id, feedback_type FROM user_classification_feedback"
            ).fetchone()
            corrections = conn.execute(
                "SELECT COUNT(*) FROM user_classification_corrections"
            ).fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(row["user_id"], "user-a")
        self.assertEqual(row["email_id"], self.email_data["id"])
        self.assertEqual(row["feedback_type"], "NOT_HELPFUL")
        self.assertEqual(corrections, 0)

    def test_spam_not_helpful_correction_reassesses_and_only_accepts_safe(self):
        response, analyzer = self.submit(
            classification="SPAM",
            feedback_type="NOT_HELPFUL",
            report=True,
        )
        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual(result["correction"]["status"], "CORRECTED_SAFE")
        self.assertTrue(result["correction"]["applied"])
        self.assertEqual(result["correction"]["classification"], "Safe")
        self.assertEqual(analyzer.call_count, 1)

        conn = self.server.feedback_connection()
        try:
            row = conn.execute(
                "SELECT user_id, email_id, original_classification, corrected_classification "
                "FROM user_classification_corrections"
            ).fetchone()
        finally:
            conn.close()
        self.assertEqual(row["user_id"], "user-a")
        self.assertEqual(row["email_id"], self.email_data["id"])
        self.assertEqual(row["original_classification"], "SPAM")
        self.assertEqual(row["corrected_classification"], "SAFE")

    def test_only_current_users_valid_cached_body_receives_correction(self):
        response, _ = self.submit()
        self.assertEqual(response.status_code, 200)
        with patch.object(self.server, "authenticated_mail_user", return_value="user-a"), \
             patch.object(self.server, "_load_email_body_cache", return_value={self.email_data["id"]: self.email_data}):
            same_user = self.client.get("/api/feedback/corrections").get_json()["corrections"]
        self.assertEqual(len(same_user), 1)
        self.assertEqual(same_user[0]["classification"], "Safe")

        with patch.object(self.server, "authenticated_mail_user", return_value="user-b"), \
             patch.object(self.server, "_load_email_body_cache", return_value={}):
            other_user = self.client.get("/api/feedback/corrections").get_json()["corrections"]
        self.assertEqual(other_user, [])

    def test_changed_content_fingerprint_does_not_reapply_correction(self):
        response, _ = self.submit()
        self.assertEqual(response.status_code, 200)
        changed = {**self.email_data, "bodyText": "Different content than the confirmed message."}
        with patch.object(self.server, "authenticated_mail_user", return_value="user-a"), \
             patch.object(self.server, "_load_email_body_cache", return_value={self.email_data["id"]: changed}):
            corrections = self.client.get("/api/feedback/corrections").get_json()["corrections"]
        self.assertEqual(corrections, [])

    def test_validated_safe_correction_keeps_poc5_version_eligibility(self):
        selected, summary = self.server._select_safe_poc4_inputs([{
            "id": self.email_data["id"],
            "classification": "Safe",
            "classification_version": self.server.POC4_SECURITY_CLASSIFICATION_VERSION,
        }])
        self.assertEqual(len(selected), 1)
        self.assertEqual(summary["eligible_safe_count"], 1)

    def test_review_or_helpful_cannot_request_safe_correction(self):
        with patch.object(self.server, "authenticated_mail_user", return_value="user-a"):
            response = self.client.post("/api/feedback", json={
                "email_id": self.email_data["id"],
                "classification": "REVIEW",
                "feedback_type": "NOT_HELPFUL",
                "report_incorrect": True,
            })
        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()
