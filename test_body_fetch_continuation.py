import tempfile
import threading
import unittest
from pathlib import Path

from body_fetch_continuation import BodyFetchCoordinator, BodyJobStore, FetchOutcome


class BodyFetchContinuationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = BodyJobStore(str(Path(self.temp.name) / "mail.sqlite3"))
        self.metadata = {"user-a": {f"a-{i}" for i in range(12)}, "user-b": {"b-1"}}
        self.bodies = {"user-a": set(), "user-b": set()}
        self.scheduled = []
        self.calls = []

        def fetch(user_id, ids):
            self.calls.append((user_id, tuple(ids)))
            self.bodies[user_id].update(ids)
            return FetchOutcome(frozenset(ids))

        self.fetcher = fetch
        self.coordinator = BodyFetchCoordinator(
            self.store,
            lambda user: self.metadata[user] - self.bodies[user],
            lambda user: len(self.metadata[user]),
            fetch,
            schedule=lambda delay, callback: self.scheduled.append((delay, callback)),
            gmail_batch_size=5,
            batches_per_cycle=1,
            continue_delay_seconds=0.75,
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_only_missing_bodies_are_fetched_and_completion_is_account_scoped(self):
        self.bodies["user-a"].add("a-0")
        status = self.coordinator.ensure("user-a")
        self.assertEqual(status["missing_body_count"], 11)
        self.assertEqual(self.coordinator.run_cycle("user-a")["cached_body_count"], 6)
        self.assertTrue(all("a-0" not in ids for _, ids in self.calls))
        self.assertEqual(self.coordinator.status("user-b")["cached_body_count"], 0)

    def test_partial_success_requeues_only_remaining_ids(self):
        self.metadata["user-a"] = {f"a-{i}" for i in range(3)}
        self.fetcher = lambda user, ids: (self.bodies[user].add(ids[0]) or FetchOutcome(frozenset({ids[0]})))
        self.coordinator.fetch_missing = self.fetcher
        first = self.coordinator.run_cycle("user-a")
        self.assertEqual(first["missing_body_count"], 2)
        self.assertEqual(first["status"], "queued")
        self.assertGreater(self.scheduled[-1][0], 0.70)

    def test_retry_after_is_respected_and_persisted(self):
        self.coordinator.fetch_missing = lambda user, ids: FetchOutcome(
            frozenset(), failure_code="gmail_quota", retry_after_seconds=420
        )
        status = self.coordinator.run_cycle("user-a")
        self.assertEqual(status["status"], "retrying")
        self.assertGreaterEqual(self.scheduled[-1][0], 419)
        self.assertEqual(self.store.read("user-a")["retry_cycles"], 1)

    def test_permanent_authorization_failure_is_not_rescheduled(self):
        self.coordinator.fetch_missing = lambda user, ids: FetchOutcome(
            frozenset(), failure_code="gmail_authorization_required",
            permanent_authorization_failure=True,
        )
        status = self.coordinator.run_cycle("user-a")
        self.assertEqual(status["status"], "authorization_required")
        self.assertEqual(len(self.scheduled), 0)

    def test_retry_budget_exhaustion_stops_automatic_work(self):
        self.store.write("user-a", status="retrying", retry_cycles=3)
        self.coordinator.fetch_missing = lambda user, ids: FetchOutcome(
            frozenset(), failure_code="gmail_transient_failure"
        )
        status = self.coordinator.run_cycle("user-a")
        self.assertEqual(status["status"], "failed")
        self.assertEqual(len(self.scheduled), 0)
        self.assertTrue(status["manual_retry_available"])

    def test_no_progress_is_converted_to_bounded_failure(self):
        self.coordinator.fetch_missing = lambda user, ids: FetchOutcome(frozenset())
        status = self.coordinator.run_cycle("user-a")
        self.assertEqual(status["status"], "retrying")
        self.assertEqual(status["failure_code"], "body_fetch_no_progress")
        self.assertEqual(self.store.read("user-a")["retry_cycles"], 1)

    def test_manual_retry_requires_authorization_validation(self):
        self.store.write("user-a", status="failed", retry_cycles=3)
        denied = self.coordinator.manual_retry("user-a", authorization_validated=False)
        self.assertEqual(denied["status"], "failed")
        self.assertEqual(len(self.scheduled), 0)
        allowed = self.coordinator.manual_retry("user-a", authorization_validated=True)
        self.assertEqual(allowed["status"], "queued")
        self.assertEqual(self.store.read("user-a")["retry_cycles"], 0)

    def test_job_state_survives_coordinator_recreation_without_storing_content(self):
        self.coordinator.fetch_missing = lambda user, ids: FetchOutcome(
            frozenset(), failure_code="temporary_network_failure"
        )
        self.coordinator.run_cycle("user-a")
        recovered_schedules = []
        recovered = BodyFetchCoordinator(
            self.store,
            lambda user: self.metadata[user] - self.bodies[user],
            lambda user: len(self.metadata[user]),
            self.fetcher,
            schedule=lambda delay, callback: recovered_schedules.append((delay, callback)),
        )
        row = self.store.read("user-a")
        self.assertEqual(row["status"], "retrying")
        self.assertEqual(row["retry_cycles"], 1)
        self.assertNotIn("pending_ids", row)
        self.assertEqual(recovered.status("user-a")["missing_body_count"], 12)
        recovered.ensure("user-a")
        self.assertEqual(len(recovered_schedules), 1)
        self.assertGreater(recovered_schedules[0][0], 0)

    def test_duplicate_concurrent_run_for_same_account_is_prevented(self):
        entered = threading.Event()
        release = threading.Event()
        calls = []

        def blocked_fetch(user, ids):
            calls.append((user, tuple(ids)))
            entered.set()
            release.wait(timeout=2)
            self.bodies[user].update(ids)
            return FetchOutcome(frozenset(ids))

        self.metadata["user-a"] = {"a-1"}
        self.coordinator.fetch_missing = blocked_fetch
        worker = threading.Thread(target=self.coordinator.run_cycle, args=("user-a",))
        worker.start()
        self.assertTrue(entered.wait(timeout=1))
        self.coordinator.run_cycle("user-a")
        release.set()
        worker.join(timeout=2)
        self.assertFalse(worker.is_alive())
        self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
