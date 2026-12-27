"""SQLite-backed single-flight scheduler. Importing this module starts nothing."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import sqlite3
import threading
import time

from hub.providers.local_runner import (
    HardwareTelemetry,
    SafetyDecision,
    evaluate_hardware_safety,
    lite_mode_profile,
    probe_hardware_telemetry,
)


_NAME = re.compile(r"[a-z0-9_-]{1,40}")
_WEIGHTS = {"light", "heavy"}
_STATUSES = ("pending", "running", "completed", "failed", "halted", "deferred")


def _instance_lock(path):
    """The OS releases the lock when its owner exits, including on a crash."""
    handle = open(str(Path(path).resolve()) + ".scheduler.lock", "a+b")
    try:
        if os.name == "nt":
            import msvcrt

            handle.seek(0)
            # Windows may briefly retain byte-range locks while a terminated
            # process's handles are being torn down.
            for attempt in range(6):
                try:
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if attempt == 5:
                        raise
                    time.sleep(0.05)
        else:
            import fcntl

            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        handle.close()
        raise RuntimeError("scheduler instance already running") from None
    return handle


def _jsonable(value):
    try:
        json.dumps(value, allow_nan=False)
    except (TypeError, ValueError):
        return None
    return value


class LocalScheduler:
    """One heavy job at a time, with lite-mode deferral and an owner halt."""

    def __init__(self, db_path, *, safety_probe=None):
        if isinstance(db_path, Path):
            if db_path.is_dir():
                raise ValueError("sqlite path required")
            target = str(db_path)
            self.db_path = db_path
        elif type(db_path) is str and db_path.strip():
            target = db_path
            self.db_path = db_path
        else:
            raise ValueError("sqlite path required")
        self._db = threading.RLock()
        self._flight = threading.Lock()
        self._lifecycle = threading.RLock()
        self._stop_tick = threading.Event()
        self._thread = None
        self._tick_failed = False
        self._safety_probe = safety_probe
        self._instance = None if target == ":memory:" else _instance_lock(target)
        self._control_generation = 0
        self._dispatching_job_id = 0
        self._last_deferred_denial = 0
        self._conn = None
        try:
            self._initialize(target)
        except Exception:
            if self._conn is not None:
                self._conn.close()
            if self._instance is not None:
                self._instance.close()
            raise

    def _initialize(self, target):
        self._conn = sqlite3.connect(target, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.isolation_level = None
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA busy_timeout=2000")
        self._conn.execute(
            """CREATE TABLE IF NOT EXISTS local_scheduler_job (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                payload TEXT NOT NULL,
                weight TEXT NOT NULL CHECK (weight IN ('light', 'heavy')),
                status TEXT NOT NULL CHECK (
                    status IN (
                        'pending', 'running', 'completed', 'failed', 'halted', 'deferred'
                    )
                ),
                cooldown_seconds REAL NOT NULL CHECK (cooldown_seconds >= 0),
                max_retries INTEGER NOT NULL CHECK (max_retries >= 0),
                attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
                next_eligible_at REAL NOT NULL,
                defer_reason TEXT,
                halt_reason TEXT,
                created_at REAL NOT NULL
            )"""
        )
        self._conn.execute(
            """CREATE TABLE IF NOT EXISTS local_scheduler_control (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                paused INTEGER NOT NULL,
                pause_reason TEXT,
                halted INTEGER NOT NULL,
                halt_reason TEXT,
                lite_mode INTEGER NOT NULL
            )"""
        )
        self._conn.execute(
            """INSERT OR IGNORE INTO local_scheduler_control
            (id, paused, pause_reason, halted, halt_reason, lite_mode)
            VALUES (1, 0, NULL, 0, NULL, 0)"""
        )
        row = self._conn.execute(
            "SELECT * FROM local_scheduler_control WHERE id=1"
        ).fetchone()
        self.paused = bool(row["paused"])
        self.pause_reason = row["pause_reason"]
        self.halted = bool(row["halted"])
        self.halt_reason = row["halt_reason"]
        self.lite_mode = bool(row["lite_mode"])
        # A crashed executor may have performed side effects. Require explicit
        # owner recovery instead of silently re-running an uncertain job.
        self._conn.execute(
            "UPDATE local_scheduler_job SET status='failed', halt_reason='owner_lost' WHERE status='running'"
        )

    def safety_decision(self, probe=None):
        profile = lite_mode_profile() if self.lite_mode else None
        try:
            sample = (probe or self._safety_probe or probe_hardware_telemetry)()
            if type(sample) is SafetyDecision:
                checked = evaluate_hardware_safety(sample.telemetry, profile)
                return checked if sample.allowed else sample
            if type(sample) is HardwareTelemetry:
                return evaluate_hardware_safety(sample, profile)
        except Exception:
            sample = None
        # Preserve the existing explicit denial protocol and its serialization
        # ordering. Only a validated hardware sample can authorize execution.
        if all(hasattr(sample, field) for field in ("allowed", "action", "to_dict")):
            if (
                type(sample.allowed) is not bool
                or sample.action not in {"allow", "throttle", "hard_stop"}
                or sample.allowed != (sample.action == "allow")
                or not callable(sample.to_dict)
            ):
                raise ValueError("safety decision required")
            if not sample.allowed:
                return sample
        return evaluate_hardware_safety(
            HardwareTelemetry(None, None, None, None), profile
        )

    def permits(self, heavy=False):
        with self._db:
            return (
                self._conn is not None
                and not self._gateway_stopped()
                and not (self.halted or self.paused or (heavy and self.lite_mode))
                and (not heavy or self.safety_decision().allowed)
            )

    def reserve_heavy(self, *, timeout=0.0):
        with self._db:
            if self._conn is None:
                return False
        wait = float(timeout or 0.0)
        acquired = (
            self._flight.acquire(timeout=wait)
            if wait > 0
            else self._flight.acquire(blocking=False)
        )
        if not acquired:
            return False
        with self._db:
            if self._conn is None:
                self._flight.release()
                return False
        return True

    def release_heavy(self):
        self._flight.release()

    def _gateway_stopped(self):
        exists = self._conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='gateway_state'"
        ).fetchone()
        if not exists:
            return False
        row = self._conn.execute(
            "SELECT stopped FROM gateway_state WHERE singleton=1"
        ).fetchone()
        return not row or bool(row[0])

    def start(self, executor, *, interval=1.0):
        if not callable(executor) or not 0.05 <= interval <= 60:
            raise ValueError("invalid scheduler tick configuration")
        with self._lifecycle:
            if self._conn is None or self._thread is not None:
                raise RuntimeError("scheduler unavailable or already started")
            self._stop_tick.clear()
            self._tick_failed = False
            if self._safety_probe is None:
                self._safety_probe = probe_hardware_telemetry

            def tick():
                while not self._stop_tick.wait(interval):
                    try:
                        self.run_next(executor)
                    except Exception:
                        self._tick_failed = True
                    else:
                        self._tick_failed = False

            self._thread = threading.Thread(
                target=tick, daemon=True, name="scheduler-tick"
            )
            self._thread.start()

    def stop(self):
        with self._lifecycle:
            self._stop_tick.set()
            if self._thread is not None:
                self._thread.join(5)
                if self._thread.is_alive():
                    raise RuntimeError("scheduler executor has not stopped")
                self._thread = None

    @contextmanager
    def _transaction(self):
        with self._db:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield
            except Exception:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            else:
                self._conn.execute("COMMIT")

    def _save_control(self):
        self._conn.execute(
            """UPDATE local_scheduler_control
            SET paused=?, pause_reason=?, halted=?, halt_reason=?, lite_mode=?
            WHERE id=1""",
            (
                int(self.paused),
                self.pause_reason,
                int(self.halted),
                self.halt_reason,
                int(self.lite_mode),
            ),
        )
        self._control_generation += 1

    def _load_control(self):
        with self._db:
            if self._conn is None:
                return
            row = self._conn.execute(
                "SELECT * FROM local_scheduler_control WHERE id=1"
            ).fetchone()
            self.paused = bool(row["paused"])
            self.pause_reason = row["pause_reason"]
            self.halted = bool(row["halted"])
            self.halt_reason = row["halt_reason"]
            self.lite_mode = bool(row["lite_mode"])

    def _job(self, row):
        payload = json.loads(row["payload"])
        if type(payload) is not dict:
            raise ValueError("payload must be an object")
        return {
            "id": row["id"],
            "name": row["name"],
            "payload": payload,
            "weight": row["weight"],
            "status": row["status"],
            "cooldown_seconds": row["cooldown_seconds"],
            "max_retries": row["max_retries"],
            "attempts": row["attempts"],
            "next_eligible_at": row["next_eligible_at"],
            "defer_reason": row["defer_reason"],
            "halt_reason": row["halt_reason"],
        }

    def _summary_locked(self):
        counts = {name: 0 for name in _STATUSES}
        for row in self._conn.execute(
            "SELECT status, count(*) AS n FROM local_scheduler_job GROUP BY status"
        ):
            counts[row["status"]] = row["n"]
        return {
            "paused": self.paused,
            "halted": self.halted,
            "halt_reason": self.halt_reason,
            "lite_mode": self.lite_mode,
            "max_concurrency": 1,
            "active_jobs": counts["running"],
            "counts": counts,
            "total_jobs": sum(counts.values()),
            "tick_failed": self._tick_failed,
        }

    def _result(self, ran, reason, **extra):
        payload = {
            "ran": bool(ran),
            "reason": reason,
            "paused": self.paused,
            "halted": self.halted,
            "halt_reason": self.halt_reason,
            "lite_mode": self.lite_mode,
            "max_concurrency": 1,
        }
        payload.update(extra)
        return payload

    def enqueue(
        self, name, payload, weight="light", cooldown_seconds=0.0, max_retries=2
    ):
        if type(name) is not str or not _NAME.fullmatch(name):
            raise ValueError("invalid job name")
        if weight not in _WEIGHTS:
            raise ValueError("invalid weight")
        if type(payload) is not dict:
            raise ValueError("payload must be an object")
        if type(cooldown_seconds) not in (int, float) or type(cooldown_seconds) is bool:
            raise ValueError("invalid cooldown")
        if cooldown_seconds < 0:
            raise ValueError("invalid cooldown")
        if type(max_retries) is not int or max_retries < 0:
            raise ValueError("invalid retries")
        try:
            encoded = json.dumps(
                payload, sort_keys=True, separators=(",", ":"), allow_nan=False
            )
        except (TypeError, ValueError) as exc:
            raise ValueError("payload must be JSON") from exc
        if len(encoded) > 8192:
            raise ValueError("payload too large")
        with self._transaction():
            cursor = self._conn.execute(
                """INSERT INTO local_scheduler_job
                (name, payload, weight, status, cooldown_seconds, max_retries,
                attempts, next_eligible_at, created_at)
                VALUES (?, ?, ?, 'pending', ?, ?, 0, 0, ?)""",
                (
                    name,
                    encoded,
                    weight,
                    float(cooldown_seconds),
                    max_retries,
                    time.time(),
                ),
            )
            row = self._conn.execute(
                "SELECT * FROM local_scheduler_job WHERE id=?",
                (cursor.lastrowid,),
            ).fetchone()
            job = self._job(row)
        return job

    def mode_guard(self):
        """Hold mode stable across a coordinated runtime operation."""
        return self._db

    def set_lite_mode(self, enabled: bool):
        if type(enabled) is not bool:
            raise ValueError("lite mode flag required")
        try:
            with self._transaction():
                self.lite_mode = enabled
                if enabled:
                    self._conn.execute(
                        """UPDATE local_scheduler_job
                        SET status='deferred', defer_reason=CASE
                            WHEN defer_reason IN ('throttle', 'hard_stop') THEN defer_reason
                            ELSE 'lite_mode' END
                        WHERE weight='heavy' AND status IN ('pending', 'running')
                        AND id != ?""",
                        (self._dispatching_job_id,),
                    )
                elif not self.halted:
                    self._conn.execute(
                        """UPDATE local_scheduler_job
                        SET status='pending', defer_reason=NULL
                        WHERE weight='heavy' AND status='deferred'
                        AND defer_reason='lite_mode'"""
                    )
                self._save_control()
                return self._summary_locked()
        except Exception:
            self._load_control()
            raise

    def pause(self, reason="manual"):
        if type(reason) is not str or not reason.strip() or len(reason) > 80:
            raise ValueError("invalid pause reason")
        try:
            with self._transaction():
                self.paused = True
                self.pause_reason = reason
                self._save_control()
                return self._summary_locked()
        except Exception:
            self._load_control()
            raise

    def resume(self):
        try:
            with self._transaction():
                self.paused = False
                self.pause_reason = None
                self.halted = False
                self.halt_reason = None
                self._conn.execute(
                    """UPDATE local_scheduler_job
                    SET status=CASE
                        WHEN defer_reason IN ('throttle', 'hard_stop') THEN 'deferred'
                        ELSE 'pending' END, halt_reason=NULL
                    WHERE status='halted'"""
                )
                self._save_control()
                return self._summary_locked()
        except Exception:
            self._load_control()
            raise

    def halt_all(self, reason="kill_switch"):
        if type(reason) is not str or not reason.strip() or len(reason) > 80:
            raise ValueError("invalid halt reason")
        try:
            with self._transaction():
                self.halted = True
                self.halt_reason = reason
                self._conn.execute(
                    """UPDATE local_scheduler_job
                    SET status='halted', halt_reason=?
                    WHERE status IN ('pending', 'running', 'deferred') AND id != ?""",
                    (reason, self._dispatching_job_id),
                )
                self._save_control()
                return self._summary_locked()
        except Exception:
            self._load_control()
            raise

    def summary(self):
        with self._db:
            return self._summary_locked()

    def run_next(self, executor, safety_probe=None, now=None):
        if not callable(executor):
            raise ValueError("executor required")
        if safety_probe is not None and not callable(safety_probe):
            raise ValueError("safety probe required")
        if now is None:
            now = time.time()
        if type(now) not in (int, float) or type(now) is bool:
            raise ValueError("invalid time")
        now = float(now)
        if not self._flight.acquire(blocking=False):
            with self._db:
                return self._result(False, "busy")
        try:
            return self._run(executor, safety_probe, now)
        finally:
            with self._db:
                self._dispatching_job_id = 0
            self._flight.release()

    def _run(self, executor, safety_probe, now, reconsider_deferred=True):
        with self._transaction():
            if self.halted:
                return self._result(False, "halted")
            if self._gateway_stopped():
                return self._result(False, "gateway_stopped")
            if self.paused:
                return self._result(False, "paused")
            rows = list(
                self._conn.execute(
                    """SELECT * FROM local_scheduler_job
                    WHERE status='pending' ORDER BY id"""
                )
            )
            legacy_busy = bool(
                self._conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='jobs'"
                ).fetchone()
                and self._conn.execute(
                    "SELECT 1 FROM jobs WHERE heavy=1 AND state IN ('running','orphaned')"
                ).fetchone()
            )
            if self.lite_mode:
                heavy_ids = [row["id"] for row in rows if row["weight"] == "heavy"]
                if heavy_ids:
                    self._conn.executemany(
                        """UPDATE local_scheduler_job
                        SET status='deferred', defer_reason='lite_mode'
                        WHERE id=? AND status='pending'""",
                        [(item,) for item in heavy_ids],
                    )
                rows = [row for row in rows if row["weight"] == "light"]
            # A previously admitted legacy lease may still be executing.
            eligible = [
                row
                for row in rows
                if row["next_eligible_at"] <= now
                and (not legacy_busy or row["weight"] == "light")
            ]
            pending_eligible = bool(eligible)
            if reconsider_deferred and (
                safety_probe is not None or self._safety_probe is not None
            ):
                eligible.extend(
                    self._conn.execute(
                        """SELECT * FROM local_scheduler_job
                    WHERE status='deferred' AND defer_reason IN ('throttle', 'hard_stop')
                    AND next_eligible_at <= ? AND (? = 0 OR weight='light')
                    ORDER BY (id <= ?), id LIMIT 1""",
                        (
                            now,
                            self.lite_mode or legacy_busy,
                            self._last_deferred_denial,
                        ),
                    )
                )
            if not eligible:
                if self.lite_mode and not rows and heavy_ids:
                    return self._result(
                        False, "lite_mode_heavy_deferred", deferred_job_ids=heavy_ids
                    )
                if legacy_busy:
                    return self._result(False, "busy")
                if rows:
                    return self._result(False, "cooldown")
                return self._result(False, "idle")
            job = self._job(min(eligible, key=lambda row: row["id"]))
            cursor = self._conn.execute(
                """UPDATE local_scheduler_job SET status='running'
                WHERE id=? AND status=?""",
                (job["id"], job["status"]),
            )
            if cursor.rowcount != 1:
                return self._result(False, "halted", job_id=job["id"])
            claim_generation = self._control_generation
        if (
            safety_probe is not None
            or job["weight"] == "heavy"
            or job["status"] == "deferred"
        ):
            try:
                decision = self.safety_decision(safety_probe)
            except ValueError:
                self._restore_pending(job)
                raise
            if not decision.allowed:
                with self._transaction():
                    self._conn.execute(
                        """UPDATE local_scheduler_job
                        SET status=CASE WHEN status='halted' THEN 'halted'
                            ELSE 'deferred' END, defer_reason=?
                        WHERE id=? AND status IN ('running', 'pending', 'deferred', 'halted')""",
                        (decision.action, job["id"]),
                    )
                # Commit the denial before invoking the decision's serializer.
                if job["status"] == "deferred":
                    self._last_deferred_denial = job["id"]
                denied = self._result(
                    False,
                    "idle" if job["status"] == "deferred" else decision.action,
                    safety=decision.to_dict(),
                    job_id=job["id"],
                    defer_reason=decision.action,
                )
                if job["status"] == "deferred" and pending_eligible:
                    return self._run(executor, safety_probe, now, False)
                return denied
        with self._transaction():
            if (
                self.halted
                or self._gateway_stopped()
                or (self.lite_mode and job["weight"] == "heavy")
            ):
                self._conn.execute(
                    "UPDATE local_scheduler_job SET status=? WHERE id=? AND status='running'",
                    (job["status"], job["id"]),
                )
                return self._result(False, "preempted", job_id=job["id"])
            if self.paused:
                self._conn.execute(
                    """UPDATE local_scheduler_job SET status=?
                    WHERE id=? AND status='running'""",
                    (job["status"], job["id"]),
                )
                return self._result(False, "paused", job_id=job["id"])
            row = self._conn.execute(
                """SELECT id FROM local_scheduler_job
                WHERE id=? AND status='running'""",
                (job["id"],),
            ).fetchone()
            if row is None:
                return self._result(False, "preempted", job_id=job["id"])
        # Admission and controls share the same lock. Once admitted, the
        # executor owns the running row until completion or failure.
        with self._db:
            changed = (
                self._control_generation != claim_generation or self._gateway_stopped()
            )
            reason = "paused" if self.paused else "preempted"
            if not changed:
                self._dispatching_job_id = job["id"]
        if changed:
            self._restore_pending(job)
            return self._result(False, reason, job_id=job["id"])
        try:
            outcome = executor(job)
        except Exception:
            return self._fail(job, now)
        return self._complete(job, outcome)

    def _restore_pending(self, job):
        with self._transaction():
            self._conn.execute(
                """UPDATE local_scheduler_job SET status=?
                WHERE id=? AND status='running'""",
                (job["status"], job["id"]),
            )

    def _fail(self, job, now):
        attempts = job["attempts"] + 1
        with self._transaction():
            if attempts <= job["max_retries"]:
                next_at = now + float(job["cooldown_seconds"])
                cursor = self._conn.execute(
                    """UPDATE local_scheduler_job
                    SET status='pending', attempts=?, next_eligible_at=?, defer_reason=NULL
                    WHERE id=? AND status='running'""",
                    (attempts, next_at, job["id"]),
                )
                if cursor.rowcount != 1:
                    return self._result(False, "preempted", job_id=job["id"])
                return self._result(
                    False,
                    "retry",
                    job_id=job["id"],
                    attempts=attempts,
                    next_eligible_at=next_at,
                )
            cursor = self._conn.execute(
                """UPDATE local_scheduler_job SET status='failed', attempts=?, defer_reason=NULL
                WHERE id=? AND status='running'""",
                (attempts, job["id"]),
            )
            if cursor.rowcount != 1:
                return self._result(False, "preempted", job_id=job["id"])
            return self._result(False, "failed", job_id=job["id"], attempts=attempts)

    def _complete(self, job, outcome):
        with self._transaction():
            cursor = self._conn.execute(
                """UPDATE local_scheduler_job SET status='completed', defer_reason=NULL
                WHERE id=? AND status='running'""",
                (job["id"],),
            )
            if cursor.rowcount != 1:
                return self._result(False, "preempted", job_id=job["id"])
            return self._result(
                True,
                "completed",
                job_id=job["id"],
                name=job["name"],
                weight=job["weight"],
                result=_jsonable(outcome),
            )

    def close(self):
        with self._lifecycle:
            self.stop()
            if not self._flight.acquire(blocking=False):
                raise RuntimeError("scheduler work has not stopped")
            try:
                with self._db:
                    conn = self._conn
                    self._conn = None
                    if conn is not None:
                        conn.close()
                    if self._instance is not None:
                        self._instance.close()
                        self._instance = None
            finally:
                self._flight.release()
