from __future__ import annotations

import importlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


class POC8InboxOverrideTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="phishsense-poc8-inbox-test-")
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
            "id": "synthetic-message-1",
            "sender": "Synthetic Service",
            "address": "service@example.test",
            "subject": "Synthetic account notice",
            "bodyText": "Synthetic offline body without secrets.",
            "bodyHtml": "<p>Synthetic offline body without secrets.</p>",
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
            conn.execute("DELETE FROM user_classification_folder_overrides")
            conn.commit()
        finally:
            conn.close()

    def submit(self, *, include_move=True):
        body = {
            "email_id": self.email_data["id"],
            "classification": "PHISHING",
            "feedback_type": "NOT_HELPFUL",
            "report_incorrect": True,
        }
        if include_move:
            body["move_to_inbox"] = True
        with patch.object(self.server, "authenticated_mail_user", return_value="account-a"), \
             patch.object(self.server, "fetch_email_content_for_user", return_value=self.email_data), \
             patch.object(self.server, "analyze_email", return_value={"classification": "PHISHING"}) as analyzer:
            response = self.client.post("/api/feedback", json=body)
        return response, analyzer

    def test_confirmed_override_persists_and_keeps_phishing_verdict(self):
        response, analyzer = self.submit()
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["correction"]["status"], "MOVED_TO_INBOX_BY_USER")
        self.assertEqual(payload["correction"]["classification"], "Phishing")
        self.assertEqual(payload["correction"]["folder_override"], "INBOX")
        self.assertIn("Moved to Inbox by user", payload["message"])
        analyzer.assert_not_called()

        conn = self.server.feedback_connection()
        try:
            row = conn.execute(
                "SELECT user_id, email_id, original_classification, folder_override, content_fingerprint "
                "FROM user_classification_folder_overrides"
            ).fetchone()
        finally:
            conn.close()
        self.assertEqual(row["user_id"], "account-a")
        self.assertEqual(row["email_id"], self.email_data["id"])
        self.assertEqual(row["original_classification"], "PHISHING")
        self.assertEqual(row["folder_override"], "INBOX")
        self.assertEqual(len(row["content_fingerprint"]), 64)

    def test_override_reappears_only_for_same_account_and_content(self):
        response, _ = self.submit()
        self.assertEqual(response.status_code, 200)
        with patch.object(self.server, "authenticated_mail_user", return_value="account-a"), \
             patch.object(self.server, "_load_email_body_cache", return_value={self.email_data["id"]: self.email_data}):
            same_account = self.client.get("/api/feedback/corrections").get_json()["folder_overrides"]
        self.assertEqual(len(same_account), 1)
        self.assertEqual(same_account[0]["original_classification"], "Phishing")

        with patch.object(self.server, "authenticated_mail_user", return_value="account-b"), \
             patch.object(self.server, "_load_email_body_cache", return_value={self.email_data["id"]: self.email_data}):
            other_account = self.client.get("/api/feedback/corrections").get_json()["folder_overrides"]
        self.assertEqual(other_account, [])

        changed = {**self.email_data, "bodyText": "Changed synthetic message content."}
        with patch.object(self.server, "authenticated_mail_user", return_value="account-a"), \
             patch.object(self.server, "_load_email_body_cache", return_value={self.email_data["id"]: changed}):
            changed_content = self.client.get("/api/feedback/corrections").get_json()["folder_overrides"]
        self.assertEqual(changed_content, [])

    def test_persisted_override_waits_for_paced_body_continuation_then_validates(self):
        response, _ = self.submit()
        self.assertEqual(response.status_code, 200)
        with patch.object(self.server, "authenticated_mail_user", return_value="account-a"), \
             patch.object(self.server, "_load_email_body_cache", return_value={}), \
             patch.object(self.server, "ensure_gmail_body_fetch_for_user", return_value={"status": "queued", "missing_body_count": 1}) as ensure_body, \
             patch.object(self.server, "fetch_email_content_for_user") as one_off_fetch:
            deferred_response = self.client.get("/api/feedback/corrections").get_json()
            self.assertEqual(deferred_response["folder_overrides"], [])
            self.assertTrue(deferred_response["validation_pending"])
            ensure_body.assert_called_once_with("account-a")
            one_off_fetch.assert_not_called()

        with patch.object(self.server, "authenticated_mail_user", return_value="account-a"), \
             patch.object(self.server, "_load_email_body_cache", return_value={self.email_data["id"]: self.email_data}), \
             patch.object(self.server, "ensure_gmail_body_fetch_for_user") as ensure_body:
            validated_response = self.client.get("/api/feedback/corrections").get_json()
            restored = validated_response["folder_overrides"]
        self.assertEqual(len(restored), 1)
        self.assertEqual(restored[0]["email_id"], self.email_data["id"])
        self.assertFalse(validated_response["validation_pending"])
        ensure_body.assert_not_called()

    def test_persisted_override_is_not_restored_when_continuation_body_changed(self):
        response, _ = self.submit()
        self.assertEqual(response.status_code, 200)
        changed = {**self.email_data, "bodyText": "Different synthetic content."}
        with patch.object(self.server, "authenticated_mail_user", return_value="account-a"), \
             patch.object(self.server, "_load_email_body_cache", return_value={}), \
             patch.object(self.server, "ensure_gmail_body_fetch_for_user", return_value={"status": "queued", "missing_body_count": 1}), \
             patch.object(self.server, "fetch_email_content_for_user") as one_off_fetch:
            pending = self.client.get("/api/feedback/corrections").get_json()["folder_overrides"]
            self.assertEqual(pending, [])
            one_off_fetch.assert_not_called()

        with patch.object(self.server, "authenticated_mail_user", return_value="account-a"), \
             patch.object(self.server, "_load_email_body_cache", return_value={self.email_data["id"]: changed}):
            restored = self.client.get("/api/feedback/corrections").get_json()["folder_overrides"]
        self.assertEqual(restored, [])

    def test_missing_body_without_continuation_progress_is_unavailable(self):
        response, _ = self.submit()
        self.assertEqual(response.status_code, 200)
        with patch.object(self.server, "authenticated_mail_user", return_value="account-a"), \
             patch.object(self.server, "_load_email_body_cache", return_value={}), \
             patch.object(self.server, "ensure_gmail_body_fetch_for_user", return_value={"status": "complete", "missing_body_count": 0}):
            payload = self.client.get("/api/feedback/corrections").get_json()
        self.assertEqual(payload["folder_overrides"], [])
        self.assertFalse(payload["validation_pending"])
        self.assertTrue(payload["validation_unavailable"])

    def test_report_without_move_keeps_phishing_routing_and_folder(self):
        response, analyzer = self.submit(include_move=False)
        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual(result["correction"]["status"], "SECURITY_CLASSIFICATION_RETAINED")
        self.assertFalse(result["correction"]["applied"])
        self.assertEqual(result["correction"]["classification"], "Phishing")
        analyzer.assert_called_once()
        conn = self.server.feedback_connection()
        try:
            count = conn.execute("SELECT COUNT(*) FROM user_classification_folder_overrides").fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(count, 0)

    def test_inbox_override_is_not_safe_eligible_for_poc5(self):
        selected, summary = self.server._select_safe_poc4_inputs([{
            "id": self.email_data["id"],
            "classification": "Phishing",
            "classification_version": self.server.POC4_SECURITY_CLASSIFICATION_VERSION,
            "userInboxOverride": True,
        }])
        self.assertEqual(selected, [])
        self.assertEqual(summary["eligible_safe_count"], 0)


if __name__ == "__main__":
    unittest.main()
