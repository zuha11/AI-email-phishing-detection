import unittest
import importlib
from datetime import datetime, timezone
from unittest import mock

import gmail_oauth


class _FakeRequest:
    def __init__(self, message_id=None, listing=None):
        self.message_id = message_id
        self.listing = listing

    def execute(self, **_kwargs):
        return self.listing or {}


class _FakeMessages:
    def __init__(self, service):
        self.service = service

    def list(self, **_kwargs):
        self.service.list_calls += 1
        return _FakeRequest(listing={
            "messages": [{"id": value} for value in self.service.ids],
        })

    def get(self, *, id, **_kwargs):
        return _FakeRequest(message_id=str(id))


class _FakeUsers:
    def __init__(self, service):
        self.service = service

    def messages(self):
        return _FakeMessages(self.service)


class _FakeBatch:
    def __init__(self, service, callback):
        self.service = service
        self.callback = callback
        self.requests = []

    def add(self, request, request_id):
        self.requests.append((str(request_id), request))

    def execute(self):
        self.service.batch_calls.append(len(self.requests))
        for message_id, _request in self.requests:
            remaining_failures = self.service.failures.get(message_id, 0)
            if remaining_failures > 0:
                self.service.failures[message_id] = remaining_failures - 1
                self.callback(message_id, None, RuntimeError("synthetic fetch failure"))
                continue
            self.callback(message_id, {
                "id": message_id,
                "internalDate": "1798372800000",
                "labelIds": ["INBOX"],
                "snippet": "synthetic preview",
                "payload": {"headers": [
                    {"name": "From", "value": "Synthetic Sender <sender@example.test>"},
                    {"name": "Subject", "value": "Synthetic message"},
                    {"name": "Date", "value": "Sat, 27 Dec 2026 10:00:00 +0000"},
                ]},
            }, None)


class _FakeService:
    def __init__(self, ids, failures=None):
        self.ids = list(ids)
        self.failures = dict(failures or {})
        self.batch_calls = []
        self.list_calls = 0

    def users(self):
        return _FakeUsers(self)

    def new_batch_http_request(self, callback):
        return _FakeBatch(self, callback)


class GmailMetadataPaginationTests(unittest.TestCase):
    def setUp(self):
        self.cache = {}
        self.services = {}
        with gmail_oauth._GMAIL_FETCH_LOCKS_GUARD:
            gmail_oauth._GMAIL_FETCH_LOCKS.clear()
            gmail_oauth._GMAIL_QUOTA_COOLDOWNS.clear()
            gmail_oauth._GMAIL_REFRESH_IN_PROGRESS.clear()
            gmail_oauth._GMAIL_METADATA_PROGRESS.clear()
            gmail_oauth._GMAIL_METADATA_JOBS.clear()
            gmail_oauth._GMAIL_METADATA_EVENTS.clear()
            gmail_oauth._GMAIL_METADATA_VERSIONS.clear()
            gmail_oauth._GMAIL_LAST_BATCH_REQUEST_AT.clear()
            gmail_oauth._GMAIL_LIST_RETRY_ATTEMPTS.clear()

        self.patches = [
            mock.patch.object(gmail_oauth, "_load_inbox_cache", side_effect=self._load_cache),
            mock.patch.object(gmail_oauth, "_save_inbox_cache_item", side_effect=self._save_cache),
            mock.patch.object(gmail_oauth, "_delete_old_inbox_cache_items"),
            mock.patch.object(gmail_oauth, "get_gmail_service", side_effect=lambda uid: self.services.get(str(uid))),
            mock.patch.object(gmail_oauth, "_gmail_quota_cooldown_active", return_value=False),
        ]
        # Metadata/body endpoint tests isolate pagination and transport. The
        # continuation coordinator has its own SQLite-focused tests, so keep
        # these existing fixtures off the live/default token database.
        server = importlib.import_module("backend_server")
        self.patches.append(mock.patch.object(
            server,
            "ensure_gmail_body_fetch_for_user",
            return_value={"status": "complete", "missing_body_count": 0},
        ))
        for patcher in self.patches:
            patcher.start()
            self.addCleanup(patcher.stop)

    def _load_cache(self, user_id):
        return dict(self.cache.get(str(user_id), {}))

    def _save_cache(self, user_id, message_id, email_data):
        self.cache.setdefault(str(user_id), {})[str(message_id)] = {
            "fetched_at": datetime.now(timezone.utc),
            "email": dict(email_data),
        }

    def _run_inbox_to_completion(self, user_id, count, *, duplicate_ids=False):
        ids = [f"m{index}" for index in range(count)]
        if duplicate_ids and ids:
            ids.extend(ids[:3])
        service = _FakeService(ids)
        self.services[str(user_id)] = service

        initial = gmail_oauth._fetch_read_unread_emails_for_user_locked(str(user_id))
        self.assertEqual(len(initial), min(count, gmail_oauth.GMAIL_METADATA_FETCH_LIMIT))
        self.assertEqual(len({email["id"] for email in initial}), len(initial))

        while True:
            with gmail_oauth._GMAIL_FETCH_LOCKS_GUARD:
                job = gmail_oauth._GMAIL_METADATA_JOBS.get(str(user_id))
                pending = bool(job and job.get("pending_ids"))
            if not pending:
                break
            state = gmail_oauth._continue_gmail_metadata_job_locked(str(user_id))
            self.assertFalse(state.get("paused"))

        progress = gmail_oauth.get_gmail_metadata_progress_for_user(str(user_id))
        self.assertEqual(progress["total_count"], count)
        self.assertEqual(progress["fetched_count"], count)
        self.assertEqual(progress["status"], "complete")
        self.assertEqual(service.list_calls, 1, "pagination must not relist Gmail for each metadata page")
        self.assertTrue(all(size <= gmail_oauth.GMAIL_METADATA_FETCH_LIMIT for size in service.batch_calls))
        self.assertEqual(len(self.cache[str(user_id)]), count)
        return service

    def test_supported_inbox_sizes_complete_in_pages_of_at_most_25(self):
        for count in (10, 25, 26, 100, 500):
            with self.subTest(count=count):
                service = self._run_inbox_to_completion(f"size-{count}", count)
                self.assertEqual(service.batch_calls[0], min(count, 25))
                self.assertEqual(sum(service.batch_calls), count)

    def test_duplicate_gmail_ids_are_deduplicated(self):
        service = self._run_inbox_to_completion("dedupe-user", 30, duplicate_ids=True)
        self.assertEqual(sum(service.batch_calls), 30)

    def test_one_transient_batch_failure_is_retried_once(self):
        service = _FakeService([f"m{index}" for index in range(10)], failures={"m2": 1})
        self.services["retry-user"] = service
        result = gmail_oauth._fetch_read_unread_emails_for_user_locked("retry-user")
        progress = gmail_oauth.get_gmail_metadata_progress_for_user("retry-user")
        self.assertEqual(len(result), 10)
        self.assertEqual(progress["status"], "complete")
        self.assertEqual(service.batch_calls, [10, 1])

    def test_permanent_metadata_failure_is_reported_without_infinite_retry(self):
        service = _FakeService([f"m{index}" for index in range(26)], failures={"m0": 100})
        self.services["partial-user"] = service
        gmail_oauth._fetch_read_unread_emails_for_user_locked("partial-user")
        while True:
            with gmail_oauth._GMAIL_FETCH_LOCKS_GUARD:
                job = gmail_oauth._GMAIL_METADATA_JOBS.get("partial-user")
                pending = bool(job and job.get("pending_ids"))
            if not pending:
                break
            gmail_oauth._continue_gmail_metadata_job_locked("partial-user")
        progress = gmail_oauth.get_gmail_metadata_progress_for_user("partial-user")
        self.assertEqual(progress["status"], "failed")
        self.assertEqual(progress["fetched_count"], 25)
        self.assertEqual(progress["failed_count"], 1)

    def test_continuation_requeues_a_transiently_failed_metadata_item_once(self):
        service = _FakeService([f"m{index}" for index in range(26)], failures={"m25": 2})
        self.services["continuation-retry-user"] = service
        gmail_oauth._fetch_read_unread_emails_for_user_locked("continuation-retry-user")

        first = gmail_oauth._continue_gmail_metadata_job_locked("continuation-retry-user")
        self.assertTrue(first["has_pending"])
        second = gmail_oauth._continue_gmail_metadata_job_locked("continuation-retry-user")
        self.assertFalse(second["has_pending"])

        progress = gmail_oauth.get_gmail_metadata_progress_for_user("continuation-retry-user")
        self.assertEqual(progress["status"], "complete")
        self.assertEqual(progress["fetched_count"], 26)
        self.assertEqual(service.list_calls, 1)

    def test_quota_pause_schedules_bounded_automatic_resume(self):
        user_id = "quota-resume-user"
        with gmail_oauth._GMAIL_FETCH_LOCKS_GUARD:
            gmail_oauth._GMAIL_METADATA_JOBS[user_id] = {
                "pending_ids": ["m2"], "total_count": 2,
                "fetched_count": 1, "failed_ids": set(),
                "quota_resume_attempts": 0, "worker_retry_attempts": 0,
            }
        gmail_oauth._set_gmail_metadata_progress(
            user_id, total_count=2, fetched_count=1, status="paused"
        )
        timer = mock.Mock()
        timer_factory = mock.Mock(return_value=timer)
        with mock.patch.object(gmail_oauth, "_continue_gmail_metadata_job_locked", return_value={"has_pending": True, "paused": True}), \
             mock.patch.object(gmail_oauth, "_gmail_quota_cooldown_active", return_value=True), \
             mock.patch.object(gmail_oauth.threading, "Timer", timer_factory):
            gmail_oauth._refresh_gmail_in_background(user_id)

        timer_factory.assert_called_once()
        timer.start.assert_called_once()
        self.assertEqual(timer_factory.call_args.args[0], gmail_oauth.GMAIL_QUOTA_COOLDOWN_SECONDS + 1)
        progress = gmail_oauth.get_gmail_metadata_progress_for_user(user_id)
        self.assertEqual(progress["status"], "retrying")
        self.assertEqual(progress["failure_code"], "gmail_quota_cooldown")

    def test_worker_exception_schedules_bounded_retry_with_sanitized_reason(self):
        user_id = "worker-retry-user"
        with gmail_oauth._GMAIL_FETCH_LOCKS_GUARD:
            gmail_oauth._GMAIL_METADATA_JOBS[user_id] = {
                "pending_ids": ["m2"], "total_count": 2,
                "fetched_count": 1, "failed_ids": set(),
                "worker_retry_attempts": 0,
            }
        gmail_oauth._set_gmail_metadata_progress(
            user_id, total_count=2, fetched_count=1, status="fetching"
        )
        timer = mock.Mock()
        with mock.patch.object(gmail_oauth, "_continue_gmail_metadata_job_locked", side_effect=RuntimeError("synthetic details must not be retained")), \
             mock.patch.object(gmail_oauth, "_gmail_quota_cooldown_active", return_value=False), \
             mock.patch.object(gmail_oauth.threading, "Timer", return_value=timer):
            gmail_oauth._refresh_gmail_in_background(user_id)

        timer.start.assert_called_once()
        progress = gmail_oauth.get_gmail_metadata_progress_for_user(user_id)
        self.assertEqual(progress["status"], "retrying")
        self.assertEqual(progress["failure_code"], "transport_error")
        self.assertEqual(progress["termination_reason"], "worker_error_retry_scheduled")

    def test_list_quota_pause_schedules_bounded_automatic_resume(self):
        user_id = "quota-list-user"
        gmail_oauth._set_gmail_metadata_progress(
            user_id,
            total_count=None,
            fetched_count=71,
            status="paused",
            failure_code="gmail_quota_http_429",
        )
        timer = mock.Mock()
        timer_factory = mock.Mock(return_value=timer)
        with mock.patch.object(gmail_oauth, "_fetch_read_unread_emails_for_user_locked", return_value=[]), \
             mock.patch.object(gmail_oauth, "_gmail_quota_cooldown_active", return_value=True), \
             mock.patch.object(gmail_oauth.threading, "Timer", timer_factory):
            gmail_oauth._refresh_gmail_in_background(user_id)

        timer_factory.assert_called_once()
        self.assertEqual(timer_factory.call_args.args[0], gmail_oauth.GMAIL_QUOTA_COOLDOWN_SECONDS + 1)
        progress = gmail_oauth.get_gmail_metadata_progress_for_user(user_id)
        self.assertEqual(progress["status"], "retrying")
        self.assertEqual(progress["failure_code"], "gmail_quota_http_429")
        self.assertEqual(progress["termination_reason"], "quota_list_retry_scheduled")

    def test_body_requests_share_the_per_user_gmail_serialization_lock(self):
        lock = mock.MagicMock()
        with mock.patch.object(gmail_oauth, "_get_gmail_fetch_lock", return_value=lock), \
             mock.patch.object(gmail_oauth, "_fetch_email_bodies_for_user_locked", return_value={"m1": {}}) as fetch:
            result = gmail_oauth.fetch_email_bodies_for_user("account-a", ["m1"])
        self.assertEqual(result, {"m1": {}})
        fetch.assert_called_once_with("account-a", ["m1"])
        lock.__enter__.assert_called_once()
        lock.__exit__.assert_called_once()

    def test_quota_retry_delay_is_account_scoped_and_bounded(self):
        with gmail_oauth._GMAIL_FETCH_LOCKS_GUARD:
            gmail_oauth._GMAIL_QUOTA_COOLDOWNS["account-a"] = gmail_oauth.time.monotonic() + 19
            gmail_oauth._GMAIL_QUOTA_COOLDOWNS["account-b"] = gmail_oauth.time.monotonic() - 1
        self.assertGreater(gmail_oauth.get_gmail_quota_retry_after_seconds_for_user("account-a"), 0)
        self.assertEqual(gmail_oauth.get_gmail_quota_retry_after_seconds_for_user("account-b"), 0)

    def test_gmail_batches_are_paced_per_account(self):
        clock = [100.0]
        sleeps = []

        def fake_sleep(seconds):
            sleeps.append(seconds)
            clock[0] += seconds

        with mock.patch.object(gmail_oauth.time, "monotonic", side_effect=lambda: clock[0]), \
             mock.patch.object(gmail_oauth.time, "sleep", side_effect=fake_sleep):
            gmail_oauth._pace_gmail_api_batch("paced-account")
            gmail_oauth._pace_gmail_api_batch("paced-account")
            gmail_oauth._pace_gmail_api_batch("other-account")

        self.assertEqual(sleeps, [gmail_oauth.GMAIL_API_BATCH_PACING_SECONDS])

    def test_quota_failure_code_preserves_http_status_without_error_payload(self):
        error = gmail_oauth.HttpError(
            gmail_oauth.httplib2.Response({"status": 429}),
            b'{"error":{"message":"private response details are not logged"}}',
        )
        self.assertEqual(
            gmail_oauth._safe_gmail_failure_code(error),
            "gmail_quota_http_429_reason_unavailable",
        )

    def test_quota_failure_code_exposes_only_allowlisted_google_reason(self):
        error = gmail_oauth.HttpError(
            gmail_oauth.httplib2.Response({"status": 403}),
            b'{"error":{"errors":[{"reason":"userRateLimitExceeded"}],"message":"private diagnostic detail"}}',
        )
        self.assertEqual(
            gmail_oauth._safe_gmail_failure_code(error),
            "gmail_quota_http_403_user_rate_limit",
        )

    def test_body_fetch_uses_small_bounded_request_batches(self):
        user_id = "body-batch-user"
        service = _FakeService([f"body-{index}" for index in range(12)])
        self.services[user_id] = service
        with mock.patch.object(gmail_oauth, "_load_email_body_cache", return_value={}), \
             mock.patch.object(gmail_oauth, "_format_email", side_effect=lambda value, include_body=False: {"id": value["id"], "body": "synthetic"}), \
             mock.patch.object(gmail_oauth, "_has_email_body", return_value=True), \
             mock.patch.object(gmail_oauth, "_save_email_body_cache_item"), \
             mock.patch.object(gmail_oauth, "_pace_gmail_api_batch"):
            result = gmail_oauth._fetch_email_bodies_for_user_locked(
                user_id, [f"body-{index}" for index in range(12)]
            )

        self.assertEqual(len(result), 12)
        self.assertEqual(
            service.batch_calls,
            [5, 5, 2],
        )
        self.assertLessEqual(
            max(service.batch_calls),
            gmail_oauth.GMAIL_BODY_REQUEST_BATCH_SIZE,
        )

    def test_background_worker_drains_remaining_pages_without_relisting(self):
        service = _FakeService([f"m{index}" for index in range(100)])
        self.services["worker-user"] = service
        initial = gmail_oauth._fetch_read_unread_emails_for_user_locked("worker-user")
        self.assertEqual(len(initial), 25)
        with mock.patch.object(gmail_oauth, "GMAIL_BACKGROUND_BATCHES_PER_WORKER", 10):
            gmail_oauth._refresh_gmail_in_background("worker-user")
        progress = gmail_oauth.get_gmail_metadata_progress_for_user("worker-user")
        self.assertEqual(progress["status"], "complete")
        self.assertEqual(progress["fetched_count"], 100)
        self.assertEqual(service.list_calls, 1)

    def test_worker_start_is_deduplicated_per_user(self):
        with mock.patch.object(gmail_oauth.threading, "Thread") as thread_class:
            gmail_oauth._start_gmail_background_refresh("same-user")
            gmail_oauth._start_gmail_background_refresh("same-user")
            self.assertEqual(thread_class.call_count, 1)
        with gmail_oauth._GMAIL_FETCH_LOCKS_GUARD:
            gmail_oauth._GMAIL_REFRESH_IN_PROGRESS.discard("same-user")

    def test_cached_retrieval_is_immediate_and_incremental_poll_does_not_restart_worker(self):
        now = datetime.now(timezone.utc)
        self.cache["cached-user"] = {
            f"m{index}": {
                "fetched_at": now,
                "email": {"id": f"m{index}", "subject": "cached"},
            }
            for index in range(3)
        }
        with mock.patch.object(gmail_oauth, "_start_gmail_background_refresh") as start:
            result = gmail_oauth.fetch_read_unread_emails_for_user("cached-user")
            self.assertEqual(len(result), 3)
            start.assert_called_once_with("cached-user")
            result = gmail_oauth.fetch_read_unread_emails_for_user(
                "cached-user", start_background=False
            )
            self.assertEqual(len(result), 3)
            start.assert_called_once_with("cached-user")

    def test_metadata_events_and_progress_are_account_scoped(self):
        self._run_inbox_to_completion("account-a", 26)
        self._run_inbox_to_completion("account-b", 10)
        a_updates, _a_version, a_reset = gmail_oauth.get_gmail_metadata_updates_for_user("account-a", 0)
        b_updates, _b_version, b_reset = gmail_oauth.get_gmail_metadata_updates_for_user("account-b", 0)
        self.assertFalse(a_reset)
        self.assertFalse(b_reset)
        self.assertEqual(len(a_updates), 26)
        self.assertEqual(len(b_updates), 10)
        self.assertEqual(gmail_oauth.get_gmail_metadata_progress_for_user("account-a")["total_count"], 26)
        self.assertEqual(gmail_oauth.get_gmail_metadata_progress_for_user("account-b")["total_count"], 10)

    def test_poc1_endpoint_exposes_progress_and_incremental_updates(self):
        server = importlib.import_module("backend_server")
        first_email = {"id": "safe-1", "sender": "Synthetic", "subject": "First"}
        next_email = {"id": "safe-2", "sender": "Synthetic", "subject": "Next"}
        progress = {
            "total_count": 26,
            "fetched_count": 25,
            "pending_count": 1,
            "failed_count": 0,
            "status": "fetching",
            "version": 4,
            "background_active": True,
            "failure_code": None,
            "termination_reason": None,
        }
        with mock.patch.object(server, "authenticated_mail_user", return_value="account-a"), \
             mock.patch.object(server, "fetch_read_unread_emails_for_user", return_value=[first_email]) as fetch, \
             mock.patch.object(server, "get_gmail_metadata_progress_for_user", return_value=dict(progress)), \
             mock.patch.object(server, "get_cached_gmail_inbox_for_user", return_value=[first_email]), \
             mock.patch.object(server, "get_gmail_metadata_updates_for_user", return_value=([next_email], 5, False)):
            client = server.app.test_client()
            first = client.get("/api/poc1/emails")
            delta = client.get("/api/poc1/emails?since_version=4")

        self.assertEqual(first.status_code, 200)
        self.assertEqual(first.get_json()["total_inbox_count"], 26)
        self.assertEqual(first.get_json()["metadata_fetched_count"], 25)
        self.assertEqual(first.get_json()["metadata_status"], "fetching")
        self.assertEqual(delta.status_code, 200)
        self.assertEqual(delta.get_json()["emails"][0]["id"], "safe-2")
        self.assertEqual(delta.get_json()["metadata_version"], 5)
        fetch.assert_any_call("account-a", start_background=False)

    def test_body_endpoint_reports_retry_delay_for_partial_results(self):
        server = importlib.import_module("backend_server")
        with mock.patch.object(server, "authenticated_mail_user", return_value="account-a"), \
             mock.patch.object(server, "fetch_email_bodies_for_user", return_value={"m1": {"id": "m1"}}), \
             mock.patch.object(server, "get_gmail_quota_retry_after_seconds_for_user", return_value=300):
            response = server.app.test_client().post(
                "/api/poc1/emails/batch-bodies",
                json={"uids": ["m1", "m2"]},
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["pending_count"], 1)
        self.assertEqual(response.get_json()["retry_after_seconds"], 300)


if __name__ == "__main__":
    unittest.main()
