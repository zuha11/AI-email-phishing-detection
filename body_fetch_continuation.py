"""Isolated, account-scoped body-cache continuation coordinator.

The adapter supplied by the application must call its existing Gmail body
fetcher. This module never opens Gmail, stores message content, or logs IDs.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from dataclasses import dataclass
from typing import Callable, Iterable

from database import auth_connection, using_postgres


@dataclass(frozen=True)
class FetchOutcome:
    cached_ids: frozenset[str]
    failure_code: str | None = None
    retry_after_seconds: int = 0
    permanent_authorization_failure: bool = False


class BodyJobStore:
    """Persist only per-account progress and retry state, never email content."""

    def __init__(self, database_path: str):
        self.database_path = database_path
        with self._connection() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS gmail_body_fetch_jobs (
                    user_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    total_count INTEGER NOT NULL DEFAULT 0,
                    cached_count INTEGER NOT NULL DEFAULT 0,
                    retry_cycles INTEGER NOT NULL DEFAULT 0,
                    next_retry_at REAL,
                    failure_code TEXT,
                    lease_until REAL,
                    updated_at REAL NOT NULL
                )
            """)

    def _connect(self):
        production_token_db = (
            Path(__file__).resolve().parent / "gmail_oauth_tokens.sqlite3"
        ).resolve()
        requested_db = Path(self.database_path).resolve()

        if using_postgres() and requested_db == production_token_db:
            return auth_connection()

        db = sqlite3.connect(self.database_path, timeout=30)
        db.row_factory = sqlite3.Row
        return db

    @contextmanager
    def _connection(self):
        db = self._connect()
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def read(self, user_id: str) -> dict | None:
        with self._connection() as db:
            row = db.execute(
                "SELECT status,total_count,cached_count,retry_cycles,"
                "next_retry_at,failure_code,lease_until,updated_at "
                "FROM gmail_body_fetch_jobs WHERE user_id=?",
                (str(user_id),),
            ).fetchone()
        return dict(row) if row else None

    def write(self, user_id: str, **values) -> None:
        allowed = {
            "status", "total_count", "cached_count", "retry_cycles",
            "next_retry_at", "failure_code", "lease_until",
        }
        if not values or values.keys() - allowed:
            raise ValueError("Unsupported body-job state field.")
        fields = list(values)
        assignments = ",".join(f"{field}=?" for field in fields)
        inserted = {
            "status": "queued", "total_count": 0, "cached_count": 0,
            "retry_cycles": 0, "next_retry_at": None, "failure_code": None,
            "lease_until": None,
        }
        inserted.update(values)
        with self._connection() as db:
            db.execute(
                "INSERT INTO gmail_body_fetch_jobs(user_id,status,total_count,"
                "cached_count,retry_cycles,next_retry_at,failure_code,lease_until,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?) "
                f"ON CONFLICT(user_id) DO UPDATE SET {assignments},updated_at=excluded.updated_at",
                (str(user_id), inserted["status"], inserted["total_count"],
                 inserted["cached_count"], inserted["retry_cycles"],
                 inserted["next_retry_at"], inserted["failure_code"],
                 inserted["lease_until"], time.time(),
                 *(values[field] for field in fields)),
            )

    def claim(self, user_id: str, lease_seconds: int = 120) -> bool:
        now = time.time()
        with self._connection() as db:
            if getattr(db, "postgres", False):
                row = db.execute(
                    "INSERT INTO gmail_body_fetch_jobs "
                    "(user_id,status,lease_until,updated_at) "
                    "VALUES(?, 'fetching', ?, ?) "
                    "ON CONFLICT(user_id) DO UPDATE SET "
                    "status='fetching', "
                    "lease_until=EXCLUDED.lease_until, "
                    "updated_at=EXCLUDED.updated_at "
                    "WHERE gmail_body_fetch_jobs.lease_until IS NULL "
                    "OR gmail_body_fetch_jobs.lease_until <= ? "
                    "RETURNING user_id",
                    (str(user_id), now + lease_seconds, now, now),
                ).fetchone()
                return row is not None

            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT lease_until FROM gmail_body_fetch_jobs WHERE user_id=?",
                (str(user_id),),
            ).fetchone()
            if row and row["lease_until"] and row["lease_until"] > now:
                db.rollback()
                return False
            db.execute(
                "INSERT INTO gmail_body_fetch_jobs(user_id,status,lease_until,updated_at) "
                "VALUES(?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET "
                "lease_until=excluded.lease_until,updated_at=excluded.updated_at",
                (str(user_id), "fetching", now + lease_seconds, now),
            )
            db.commit()
            return True

    def release(self, user_id: str) -> None:
        self.write(user_id, lease_until=None)


class BodyFetchCoordinator:
    """Bounded resumable work over IDs the authenticated adapter says lack bodies."""

    def __init__(
        self,
        store: BodyJobStore,
        get_missing_ids: Callable[[str], Iterable[str]],
        get_total_count: Callable[[str], int],
        fetch_missing: Callable[[str, list[str]], FetchOutcome],
        *,
        schedule: Callable[[float, Callable[[], None]], None] | None = None,
        gmail_batch_size: int = 5,
        batches_per_cycle: int = 4,
        max_retry_cycles: int = 3,
        quota_cooldown_seconds: int = 300,
        continue_delay_seconds: float = 0.75,
    ):
        self.store = store
        self.get_missing_ids = get_missing_ids
        self.get_total_count = get_total_count
        self.fetch_missing = fetch_missing
        self.schedule = schedule or self._schedule_thread
        self.gmail_batch_size = gmail_batch_size
        self.window_size = gmail_batch_size * batches_per_cycle
        self.max_retry_cycles = max_retry_cycles
        self.quota_cooldown_seconds = quota_cooldown_seconds
        self.continue_delay_seconds = continue_delay_seconds
        self._guard = threading.Lock()
        self._active: set[str] = set()
        self._scheduled: set[str] = set()

    @staticmethod
    def _schedule_thread(delay: float, callback: Callable[[], None]) -> None:
        timer = threading.Timer(max(0, delay), callback)
        timer.daemon = True
        timer.start()

    def status(self, user_id: str) -> dict:
        # The adapter uses only the authenticated account ID and its own cache.
        missing = list(dict.fromkeys(str(value) for value in self.get_missing_ids(str(user_id))))
        total = max(0, int(self.get_total_count(str(user_id))))
        row = self.store.read(str(user_id)) or {}
        cached = max(0, total - len(missing))
        return {
            "status": row.get("status", "complete" if not missing else "queued"),
            "total_count": total,
            "cached_body_count": cached,
            "missing_body_count": len(missing),
            "retry_cycles": int(row.get("retry_cycles") or 0),
            "next_retry_at": row.get("next_retry_at"),
            "failure_code": row.get("failure_code"),
            "manual_retry_available": bool(
                missing and row.get("status") in {"failed", "authorization_required"}
            ),
        }

    def ensure(self, user_id: str) -> dict:
        user_id = str(user_id)
        status = self.status(user_id)
        if not status["missing_body_count"]:
            self.store.write(
                user_id, status="complete", total_count=status["total_count"],
                cached_count=status["cached_body_count"], retry_cycles=0,
                next_retry_at=None, failure_code=None,
            )
            return self.status(user_id)

        row = self.store.read(user_id) or {}
        if row.get("status") in {"failed", "authorization_required"}:
            return status
        due_at = row.get("next_retry_at")
        now = time.time()
        delay = max(
            0.0,
            float(due_at or 0) - now,
            float(row.get("lease_until") or 0) - now,
        )
        self.store.write(
            user_id,
            status="retrying" if delay else "queued",
            total_count=status["total_count"],
            cached_count=status["cached_body_count"],
            retry_cycles=int(row.get("retry_cycles") or 0),
            next_retry_at=due_at,
            failure_code=row.get("failure_code"),
        )
        self._schedule_once(user_id, delay)
        return self.status(user_id)

    def manual_retry(self, user_id: str, *, authorization_validated: bool) -> dict:
        if not authorization_validated:
            return self.status(user_id)
        user_id = str(user_id)
        status = self.status(user_id)
        if not status["missing_body_count"]:
            return self.ensure(user_id)
        self.store.write(
            user_id, status="queued", total_count=status["total_count"],
            cached_count=status["cached_body_count"], retry_cycles=0,
            next_retry_at=None, failure_code=None,
        )
        self._schedule_once(user_id, 0)
        return self.status(user_id)

    def run_cycle(self, user_id: str) -> dict:
        """One worker pass; exposed for deterministic tests and adapter wiring."""
        user_id = str(user_id)
        with self._guard:
            if user_id in self._active:
                return self.status(user_id)
            claimed = self.store.claim(user_id)
            if claimed:
                self._active.add(user_id)
        if not claimed:
            row = self.store.read(user_id) or {}
            lease_until = float(row.get("lease_until") or 0)
            if lease_until > time.time():
                self._schedule_once(user_id, lease_until - time.time() + 0.1)
            return self.status(user_id)
        try:
            missing = list(dict.fromkeys(str(value) for value in self.get_missing_ids(user_id)))
            total = max(0, int(self.get_total_count(user_id)))
            row = self.store.read(user_id) or {}
            if not missing:
                self.store.write(
                    user_id, status="complete", total_count=total,
                    cached_count=total, retry_cycles=0, next_retry_at=None,
                    failure_code=None,
                )
                return self.status(user_id)

            outcome = FetchOutcome(frozenset())
            for offset in range(0, min(len(missing), self.window_size), self.window_size):
                window = missing[offset:offset + self.window_size]
                before_count = len(missing)
                outcome = self.fetch_missing(user_id, window)
                # Recompute from the account-scoped body cache through adapter.
                missing = list(dict.fromkeys(str(value) for value in self.get_missing_ids(user_id)))
                if not missing:
                    break
                if (
                    len(missing) >= before_count
                    and not outcome.failure_code
                    and not outcome.retry_after_seconds
                    and not outcome.permanent_authorization_failure
                ):
                    outcome = FetchOutcome(
                        outcome.cached_ids, failure_code="body_fetch_no_progress"
                    )
                if outcome.permanent_authorization_failure or outcome.retry_after_seconds:
                    break

            cached = max(0, total - len(missing))
            cycles = int(row.get("retry_cycles") or 0)
            if not missing:
                status, next_at, failure = "complete", None, None
                cycles = 0
            elif outcome.permanent_authorization_failure:
                status, next_at = "authorization_required", None
                failure = outcome.failure_code or "gmail_authorization_required"
            elif outcome.retry_after_seconds or outcome.failure_code:
                cycles += 1
                if cycles > self.max_retry_cycles:
                    status, next_at = "failed", None
                else:
                    retry_after = (
                        max(self.quota_cooldown_seconds, int(outcome.retry_after_seconds))
                        if outcome.retry_after_seconds and outcome.failure_code == "gmail_quota"
                        else max(1, int(outcome.retry_after_seconds))
                        if outcome.retry_after_seconds
                        else min(2 ** cycles, 30)
                    )
                    status, next_at = "retrying", time.time() + retry_after
                failure = outcome.failure_code or "gmail_transient_failure"
            else:
                # Successful bounded windows continue automatically; this is not
                # counted as a failed retry cycle.
                status, next_at, failure = "queued", time.time() + self.continue_delay_seconds, None
            self.store.write(
                user_id, status=status, total_count=total, cached_count=cached,
                retry_cycles=cycles, next_retry_at=next_at, failure_code=failure,
            )
            if status in {"queued", "retrying"}:
                self._schedule_once(user_id, max(0, next_at - time.time()))
            return self.status(user_id)
        finally:
            self.store.release(user_id)
            with self._guard:
                self._active.discard(user_id)

    def _schedule_once(self, user_id: str, delay: float) -> None:
        user_id = str(user_id)
        with self._guard:
            if user_id in self._scheduled:
                return
            self._scheduled.add(user_id)

        def start_cycle():
            with self._guard:
                self._scheduled.discard(user_id)
            self.run_cycle(user_id)

        self.schedule(delay, start_cycle)
