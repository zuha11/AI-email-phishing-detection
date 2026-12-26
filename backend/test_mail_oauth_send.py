from __future__ import annotations

import importlib
import os
import sys
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


class MailOAuthSendRouteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="phishsense-mail-send-test-")
        base = Path(cls.temp.name)
        auth_db = base / "auth.sqlite3"
        auth_db.touch()
        os.environ["DATABASE_URL"] = ""
        os.environ["AUTH_DB_PATH"] = str(auth_db)
        os.environ["MAIL_DB_PATH"] = str(base / "mail.sqlite3")
        os.environ["FLASK_SECRET_KEY"] = "isolated-mail-send-secret-" + "x" * 40
        database = importlib.import_module("database")
        database.DATABASE_URL = ""
        database.AUTH_DB_PATH = str(auth_db)
        database.MAIL_DB_PATH = str(base / "mail.sqlite3")
        auth_api = importlib.import_module("auth_api")
        auth_api.AUTH_DB_PATH = str(auth_db)
        gmail_oauth = importlib.import_module("gmail_oauth")
        gmail_oauth.TOKEN_DB = str(base / "tokens.sqlite3")
        cls.server = importlib.import_module("backend_server")
        cls.server.THREAT_HISTORY_DB = str(base / "threats.sqlite3")
        cls.server.FEEDBACK_DB = str(base / "feedback.sqlite3")
        cls.client = cls.server.app.test_client()

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    @staticmethod
    def payload(draft_id=""):
        return {
            "recipient": "recipient@example.test",
            "subject": "Offline send test",
            "body": "Harmless mocked message body.",
            "draft_id": draft_id,
        }

    def test_success_sends_as_authenticated_user_then_deletes_only_their_draft(self):
        events = []
        connection = Mock()

        @contextmanager
        def fake_mail_connection():
            events.append("draft-db")
            yield connection

        def fake_send(**kwargs):
            events.append("gmail-send")
            return {"id": "mock-message"}

        with patch.object(self.server, "authenticated_mail_user", return_value="user-a"), \
             patch.object(self.server, "send_gmail_message_for_user", side_effect=fake_send) as sender, \
             patch.object(self.server, "mail_connection", side_effect=fake_mail_connection):
            response = self.client.post("/api/mail/send", json=self.payload("draft-a"))

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()["success"])
        self.assertTrue(response.get_json()["draft_deleted"])
        self.assertEqual(events, ["gmail-send", "draft-db"])
        sender.assert_called_once_with(
            user_id="user-a",
            to="recipient@example.test",
            subject="Offline send test",
            body="Harmless mocked message body.",
        )
        connection.execute.assert_called_once()
        self.assertEqual(connection.execute.call_args.args[1], ("draft-a", "user-a"))

    def test_two_authenticated_accounts_select_two_distinct_oauth_users(self):
        sent_users = []
        with patch.object(self.server, "send_gmail_message_for_user", side_effect=lambda **kwargs: sent_users.append(kwargs["user_id"]) or {}):
            for user_id in ("user-a", "user-b"):
                with patch.object(self.server, "authenticated_mail_user", return_value=user_id):
                    response = self.client.post("/api/mail/send", json=self.payload())
                    self.assertEqual(response.status_code, 200)
        self.assertEqual(sent_users, ["user-a", "user-b"])

    def test_disconnected_gmail_returns_clear_conflict_and_preserves_draft(self):
        with patch.object(self.server, "authenticated_mail_user", return_value="user-a"), \
             patch.object(self.server, "send_gmail_message_for_user", side_effect=self.server.GmailConnectionMissingError()), \
             patch.object(self.server, "mail_connection") as draft_db:
            response = self.client.post("/api/mail/send", json=self.payload("draft-a"))
        self.assertEqual(response.status_code, 409)
        self.assertIn("Connect Gmail", response.get_json()["error"])
        draft_db.assert_not_called()

    def test_expired_or_unusable_authorization_returns_reconnect_error(self):
        with patch.object(self.server, "authenticated_mail_user", return_value="user-a"), \
             patch.object(self.server, "send_gmail_message_for_user", side_effect=self.server.GmailReauthorizationRequiredError()), \
             patch.object(self.server, "mail_connection") as draft_db:
            response = self.client.post("/api/mail/send", json=self.payload("draft-a"))
        self.assertEqual(response.status_code, 401)
        self.assertIn("Reconnect Gmail", response.get_json()["error"])
        draft_db.assert_not_called()

    def test_gmail_api_failure_returns_502_and_preserves_draft(self):
        with patch.object(self.server, "authenticated_mail_user", return_value="user-a"), \
             patch.object(self.server, "send_gmail_message_for_user", side_effect=RuntimeError("mocked send failure")), \
             patch.object(self.server, "mail_connection") as draft_db:
            response = self.client.post("/api/mail/send", json=self.payload("draft-a"))
        self.assertEqual(response.status_code, 502)
        self.assertIn("could not send", response.get_json()["error"].lower())
        draft_db.assert_not_called()

    def test_account_endpoint_returns_authenticated_users_connected_address(self):
        with patch.object(self.server, "authenticated_mail_user", return_value="user-b"), \
             patch.object(self.server, "get_gmail_status", return_value={
                 "connected": True,
                 "gmail_address": "user-b@example.test",
                 "reauthorization_required": False,
             }) as status:
            response = self.client.get("/api/mail/account")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["from"], "user-b@example.test")
        status.assert_called_once_with("user-b")


if __name__ == "__main__":
    unittest.main()
