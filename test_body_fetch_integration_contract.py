from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import gmail_oauth


ROOT = Path(__file__).parent


class BodyFetchIntegrationContractTests(unittest.TestCase):
    def test_progress_and_retry_routes_are_authenticated_and_user_scoped(self):
        source = (ROOT / "backend_server.py").read_text(encoding="utf-8")
        progress = source.split('def get_poc1_email_body_progress():', 1)[1].split(
            '@app.route("/api/poc1/emails/body-retry"', 1
        )[0]
        retry = source.split('def retry_poc1_email_body_fetch():', 1)[1].split(
            '@app.route("/api/poc1/emails/batch-bodies"', 1
        )[0]
        for handler in (progress, retry):
            self.assertIn("authenticated_mail_user()", handler)
            self.assertIn("user_id", handler)
        self.assertIn("ensure_gmail_body_fetch_for_user(user_id)", progress)
        self.assertIn("retry_gmail_body_fetch_for_user(user_id)", retry)

    def test_cache_only_analysis_does_not_start_another_gmail_fetch(self):
        backend = (ROOT / "backend_server.py").read_text(encoding="utf-8")
        frontend = (ROOT / "src" / "App.tsx").read_text(encoding="utf-8")
        self.assertIn('payload.get("cache_only") is True', backend)
        self.assertIn('_load_email_body_cache(user_id, email_ids)', backend)
        self.assertIn("cache_only: useCachedInboxOnly", frontend)

    def test_duplicate_write_only_scan_summary_was_removed(self):
        frontend = (ROOT / "src" / "App.tsx").read_text(encoding="utf-8")
        self.assertNotIn("getScanCacheKey", frontend)
        self.assertNotIn('localStorage.setItem(\n          getScanCacheKey', frontend)
        self.assertIn("saveCachedEmails(requestedUserId, results)", frontend)

    def test_new_body_progress_triggers_pending_analysis_from_cache_only(self):
        frontend = (ROOT / "src" / "App.tsx").read_text(encoding="utf-8")
        self.assertIn("loadClassifiedEmailsRef.current?.(true, true, true)", frontend)
        self.assertIn("bodyCacheCountsRef.current", frontend)
        self.assertIn("cache_only: useCachedInboxOnly", frontend)
        self.assertIn('normalizeFinalClassification(email.classification) === "Pending"', frontend)

    def test_body_cache_advanced_event_is_account_scoped_and_poc5_consumes_it(self):
        frontend = (ROOT / "src" / "App.tsx").read_text(encoding="utf-8")
        categories = (ROOT / "src" / "pages" / "Categories.tsx").read_text(encoding="utf-8")
        self.assertIn('new CustomEvent("smartmail-body-cache-advanced", {', frontend)
        self.assertIn("detail: { userId }", frontend)
        self.assertIn('previousCount !== undefined && cachedCount > previousCount', frontend)
        self.assertIn('window.addEventListener("smartmail-body-cache-advanced", handleBodyCacheAdvanced)', categories)
        self.assertIn("detail?.userId !== activeUserId", categories)
        self.assertIn("loadCategorizedEmails(undefined, true, true)", categories)

    def test_missing_body_query_is_scoped_to_user_and_body_cache(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "mail.sqlite3")
            db = sqlite3.connect(path)
            try:
                db.executescript("""
                    CREATE TABLE gmail_inbox_metadata_cache (
                        user_id TEXT, message_id TEXT, fetched_at TEXT
                    );
                    CREATE TABLE gmail_email_body_cache (
                        user_id TEXT, message_id TEXT
                    );
                    INSERT INTO gmail_inbox_metadata_cache VALUES
                        ('user-a','a-1','1'),('user-a','a-2','2'),('user-b','b-1','1');
                    INSERT INTO gmail_email_body_cache VALUES ('user-a','a-1');
                """)
            finally:
                db.close()
            with patch.object(gmail_oauth, "TOKEN_DB", path):
                self.assertEqual(gmail_oauth._get_missing_gmail_body_ids("user-a"), ["a-2"])
                self.assertEqual(gmail_oauth._get_missing_gmail_body_ids("user-b"), ["b-1"])


if __name__ == "__main__":
    unittest.main()
