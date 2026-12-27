from __future__ import annotations

import importlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


class POC4SafeEligibilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="phishsense-poc4-safe-test-")
        base = Path(cls.temp.name)
        auth_db = base / "auth.sqlite3"
        auth_db.touch()
        os.environ["DATABASE_URL"] = ""
        os.environ["AUTH_DB_PATH"] = str(auth_db)
        os.environ["MAIL_DB_PATH"] = str(base / "mail.sqlite3")
        os.environ["FLASK_SECRET_KEY"] = "isolated-poc4-test-secret-" + "x" * 40
        database = importlib.import_module("database")
        database.DATABASE_URL = ""
        database.AUTH_DB_PATH = str(auth_db)
        database.MAIL_DB_PATH = str(base / "mail.sqlite3")
        auth_api = importlib.import_module("auth_api")
        auth_api.AUTH_DB_PATH = str(auth_db)
        gmail_oauth = importlib.import_module("gmail_oauth")
        gmail_oauth.TOKEN_DB = str(base / "tokens.sqlite3")
        cls.server = importlib.import_module("backend_server")
        cls.client = cls.server.app.test_client()

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def setUp(self):
        self.server._POC4_CACHE.clear()
        self.server._POC4_REFRESHING.clear()
        self.server._POC4_REFRESH_ERRORS.clear()
        self.server._POC4_ACTIVE_SNAPSHOT_KEYS.clear()
        self.server._POC4_PENDING_SNAPSHOTS.clear()
        self.body_cache_patch = patch.object(
            self.server,
            "_load_email_body_cache",
            side_effect=lambda user_id, email_ids: {
                str(email_id): {"bodyText": f"Complete cached test body for {email_id}"}
                for email_id in email_ids
            },
        )
        self.body_cache_patch.start()

    def tearDown(self):
        self.body_cache_patch.stop()

    @staticmethod
    def email(email_id, classification="Safe", version="13", **extra):
        value = {
            "id": email_id,
            "classification": classification,
            "classification_version": version,
            "subject": "Synthetic category test",
            "body": "Harmless test content.",
            "preview": "Harmless preview.",
        }
        value.update(extra)
        return value

    def test_only_current_version_safe_records_are_selected(self):
        candidates = [
            self.email("safe"),
            self.email("spam", "Spam"),
            self.email("phishing", "Phishing"),
            self.email("review", "Review"),
            self.email("pending", "Pending"),
            {"id": "missing-class", "classification_version": "13"},
            self.email("missing-version", version=""),
            self.email("old-version", version="12"),
            self.email("override", manualSafeOverride=True),
        ]
        selected, summary = self.server._select_safe_poc4_inputs(candidates)
        self.assertEqual([item["id"] for item in selected], ["safe"])
        self.assertEqual(summary["eligible_safe_count"], 1)
        self.assertEqual(summary["deferred_count"], 8)

    def test_backend_endpoint_rechecks_eligibility_and_does_not_retrieve_gmail(self):
        self.server.poc4_hybrid_loaded = True
        records = [
            self.email("safe"),
            self.email("review", "Review"),
            self.email("pending", "Pending"),
        ]
        with patch.object(self.server, "authenticated_mail_user", return_value="user-a"),              patch.object(self.server, "_start_poc4_background_refresh") as start,              patch.object(self.server, "fetch_read_unread_emails_for_user", side_effect=AssertionError("Gmail retrieval is out of scope")) as fetch,              patch.object(self.server, "fetch_email_bodies_for_user", side_effect=AssertionError("Gmail retrieval is out of scope")) as bodies:
            response = self.client.post("/api/poc4/categorize-inbox", json={"emails": records})
        self.assertEqual(response.status_code, 202)
        payload = response.get_json()
        self.assertEqual(payload["eligible_safe_count"], 1)
        self.assertEqual(payload["deferred_count"], 2)
        started = start.call_args.args
        self.assertEqual([item["id"] for item in started[1]], ["safe"])
        fetch.assert_not_called()
        bodies.assert_not_called()

    def test_missing_authoritative_classification_is_deferred(self):
        self.server.poc4_hybrid_loaded = True
        with patch.object(self.server, "authenticated_mail_user", return_value="user-a"),              patch.object(self.server, "_start_poc4_background_refresh") as start:
            response = self.client.post("/api/poc4/categorize-inbox", json={
                "emails": [{"id": "pending", "subject": "No final class", "classification_version": "13"}]
            })
        self.assertEqual(response.status_code, 202)
        self.assertEqual(response.get_json()["eligible_safe_count"], 0)
        self.assertEqual(response.get_json()["deferred_count"], 1)
        self.assertEqual(start.call_args.args[1], [])

    def test_transition_out_of_safe_removes_row_and_reuses_unchanged_safe_result(self):
        self.server.poc4_hybrid_loaded = True
        safe_a = self.email("a")
        safe_b = self.email("b", unread=False)
        with patch.object(self.server, "categorize_with_bundle", return_value={
            "status": "categorized", "category": "Personal", "categories": ["Personal"]
        }) as categorize:
            first, _summary, fingerprints = self.server._build_poc4_emails("user-a", [safe_a, safe_b])
            self.assertEqual({item["id"] for item in first}, {"a", "b"})
            self.assertEqual(categorize.call_count, 2)
            safe_b_updated = self.email("b", unread=True)
            second, summary, next_fingerprints = self.server._build_poc4_emails(
                "user-a", [safe_b_updated], reusable_cache={"emails": first, "source_fingerprints": fingerprints}
            )
        self.assertEqual([item["id"] for item in second], ["b"])
        self.assertEqual(summary["eligible_safe_count"], 1)
        self.assertEqual(set(next_fingerprints.keys()), {"b"})
        self.assertEqual(categorize.call_count, 2)
        self.assertTrue(all(item["final_classification"] == "Safe" for item in second))
        self.assertTrue(second[0]["unread"])
        self.assertEqual(second[0]["read_status"], "Unread")

        # Once the remaining Safe email also moves out of Safe, the next cache
        # snapshot contains no categorized rows and reuses no Gmail/security path.
        self.server._POC4_CACHE["user-a"] = {
            "emails": second,
            "source_fingerprints": next_fingerprints,
            "snapshot_key": self.server._poc4_snapshot_key([safe_b_updated]),
            "summary": summary,
        }
        empty_key = self.server._poc4_snapshot_key([])
        self.server._refresh_poc4_cache("user-a", [], empty_key)
        self.assertEqual(self.server._POC4_CACHE["user-a"]["emails"], [])

    def test_full_body_cache_replaces_client_body_and_preview(self):
        self.server.poc4_hybrid_loaded = True
        row = self.email("cache-body", body="client-supplied-preview-only", preview="placeholder")
        with patch.object(
            self.server, "_load_email_body_cache",
            return_value={"cache-body": {"bodyText": "Canonical full cached message body."}},
        ), patch.object(
            self.server, "categorize_with_bundle",
            return_value={"status": "categorized", "category": "Orders and Delivery", "categories": ["Orders and Delivery"]},
        ) as categorize:
            emails, summary, _fingerprints = self.server._build_poc4_emails("scope-a", [row])

        self.assertEqual(categorize.call_args.args, (row["subject"], "Canonical full cached message body."))
        self.assertEqual(emails[0]["categories"], ["Orders and Delivery"])
        self.assertEqual(summary["categorized_count"], 1)
        self.assertEqual(summary["deferred_body_count"], 0)

    def test_missing_full_body_is_deferred_and_placeholder_is_never_inferred(self):
        self.server.poc4_hybrid_loaded = True
        row = self.email("missing-body", body="", preview="Open email to view its message preview.")
        with patch.object(self.server, "_load_email_body_cache", return_value={}), patch.object(
            self.server, "categorize_with_bundle",
        ) as categorize:
            emails, summary, _fingerprints = self.server._build_poc4_emails("scope-a", [row])

        self.assertEqual(emails, [])
        self.assertEqual(summary["eligible_safe_count"], 1)
        self.assertEqual(summary["categorized_count"], 0)
        self.assertEqual(summary["unassigned_count"], 0)
        self.assertEqual(summary["deferred_body_count"], 1)
        self.assertEqual(summary["deferred_count"], 1)
        self.assertEqual(summary["missing_content_count"], 1)
        categorize.assert_not_called()

    def test_placeholder_cached_body_is_deferred(self):
        self.server.poc4_hybrid_loaded = True
        row = self.email("placeholder-body", body="", preview="Order confirmation preview")
        with patch.object(
            self.server, "_load_email_body_cache",
            return_value={"placeholder-body": {"bodyText": "Open email to view its message preview."}},
        ), patch.object(self.server, "categorize_with_bundle") as categorize:
            emails, summary, _fingerprints = self.server._build_poc4_emails("scope-a", [row])

        self.assertEqual(emails, [])
        self.assertEqual(summary["deferred_body_count"], 1)
        categorize.assert_not_called()

    def test_body_cache_lookup_is_account_scoped(self):
        self.server.poc4_hybrid_loaded = True
        row = self.email("same-id", body="", preview="Safe preview text")
        lookup_results = {
            "scope-a": {"same-id": {"bodyText": "Account A canonical body."}},
            "scope-b": {},
        }
        with patch.object(
            self.server, "_load_email_body_cache",
            side_effect=lambda user_id, ids: lookup_results[str(user_id)],
        ), patch.object(
            self.server, "categorize_with_bundle",
            return_value={"status": "categorized", "category": "Personal", "categories": ["Personal"]},
        ) as categorize:
            account_a, summary_a, _ = self.server._build_poc4_emails("scope-a", [row])
            account_b, summary_b, _ = self.server._build_poc4_emails("scope-b", [row])

        self.assertEqual(len(account_a), 1)
        self.assertEqual(summary_a["deferred_body_count"], 0)
        self.assertEqual(account_b, [])
        self.assertEqual(summary_b["deferred_body_count"], 1)
        self.assertEqual(categorize.call_count, 1)

    def test_identical_full_body_result_is_reused(self):
        self.server.poc4_hybrid_loaded = True
        row = self.email("reuse-full", body="", preview="A harmless preview")
        body_cache = {"reuse-full": {"bodyText": "Canonical unchanged full body."}}
        with patch.object(self.server, "_load_email_body_cache", return_value=body_cache), patch.object(
            self.server, "categorize_with_bundle",
            return_value={"status": "categorized", "category": "Personal", "categories": ["Personal"]},
        ) as categorize:
            first, _summary, fingerprints = self.server._build_poc4_emails("scope-a", [row])
            second, summary, _ = self.server._build_poc4_emails(
                "scope-a", [row], reusable_cache={"emails": first, "source_fingerprints": fingerprints}
            )

        self.assertEqual(categorize.call_count, 1)
        self.assertEqual(second[0]["categories"], ["Personal"])
        self.assertEqual(summary["categorized_count"], 1)

    def test_preview_derived_result_is_invalidated_when_full_body_arrives(self):
        self.server.poc4_hybrid_loaded = True
        row = self.email("preview-upgrade", body="", preview="Order confirmation preview")
        selected, _ = self.server._select_safe_poc4_inputs([row])
        preview_fingerprint = self.server._poc4_input_fingerprint(selected[0])
        stale_preview_result = {
            **selected[0], "status": "unassigned", "categories": [],
            "final_classification": "Safe",
        }
        reusable = {
            "emails": [stale_preview_result],
            "source_fingerprints": {"preview-upgrade": preview_fingerprint},
        }
        with patch.object(
            self.server, "_load_email_body_cache",
            return_value={"preview-upgrade": {"bodyText": "Order was placed; complete canonical content."}},
        ), patch.object(
            self.server, "categorize_with_bundle",
            return_value={"status": "categorized", "category": "Orders and Delivery", "categories": ["Orders and Delivery"]},
        ) as categorize:
            emails, summary, fingerprints = self.server._build_poc4_emails(
                "scope-a", [row], reusable_cache=reusable
            )

        categorize.assert_called_once()
        self.assertEqual(emails[0]["categories"], ["Orders and Delivery"])
        self.assertEqual(summary["unassigned_count"], 0)
        self.assertNotEqual(fingerprints["preview-upgrade"], preview_fingerprint)

    def test_single_email_endpoint_returns_deferred_without_preview_inference(self):
        self.server.poc4_hybrid_loaded = True
        with patch.object(self.server, "authenticated_mail_user", return_value="scope-a"), patch.object(
            self.server, "_load_email_body_cache", return_value={}
        ), patch.object(self.server, "categorize_with_bundle") as categorize:
            response = self.client.post("/api/poc4/categorize", json=self.email(
                "single-deferred", body="", preview="Open email to view its message preview."
            ))

        payload = response.get_json()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(payload["status"], "deferred")
        self.assertEqual(payload["reason"], "full_body_not_available_in_account_cache")
        categorize.assert_not_called()


if __name__ == "__main__":
    unittest.main()
