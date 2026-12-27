"""Durable queue with fencing and explicit recovery of expired heavy jobs."""

from dataclasses import dataclass
from contextlib import nullcontext
from uuid import uuid4
import time
from ..orchestrator.schemas import encode, parse, string

MAX_LOCAL_HEAVY_JOBS = 1


@dataclass(frozen=True)
class Lease:
    id: str
    token: str
    payload: dict
    tag: str
    heavy: bool


class Dispatcher:
    def __init__(
        self, store, resources, clock=time.time, *, governor=None, gateway=None
    ):
        self.store = store
        self.resources = resources
        self.clock = clock
        self.governor = governor
        self.gateway = gateway
        self._reserved = None

    def allowed(self, heavy=False, *, continuing=False):
        try:
            if self.gateway is not None:
                self.gateway.checkpoint()
            if self.governor is None:
                with self.store.transaction() as db:
                    governed = db.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='local_scheduler_control'"
                    ).fetchone()
                    stopped = self._gateway_stopped(db)
                if governed or stopped:
                    return False
            if self.governor is not None and not self.governor.permits(heavy):
                return False
            if heavy:
                return (
                    not self.resources.must_pause()
                    if continuing
                    else self.resources.allowed()
                )
            return True
        except Exception:
            return False

    def _release(self, token):
        if self.governor is not None and self._reserved == token:
            self._reserved = None
            self.governor.release_heavy()

    def _gateway_stopped(self, db):
        if not db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='gateway_state'"
        ).fetchone():
            return False
        state = db.execute(
            "SELECT stopped FROM gateway_state WHERE singleton=1"
        ).fetchone()
        return not state or bool(state[0])

    def enqueue(self, job_id, tag, payload, *, heavy=False):
        string(job_id, 128)
        if (
            tag not in ("LOCAL", "CLOUD")
            or type(heavy) is not bool
            or (heavy and tag != "LOCAL")
            or type(payload) is not dict
        ):
            raise ValueError("invalid job")
        data = encode(payload)
        with self.store.transaction() as db:
            existing = db.execute(
                "SELECT tag,heavy,payload FROM jobs WHERE id=?", (job_id,)
            ).fetchone()
            if existing:
                if tuple(existing) != (tag, int(heavy), data):
                    raise ValueError("job id collision")
                return job_id
            db.execute(
                "INSERT INTO jobs(id,tag,heavy,payload,state,created) VALUES(?,?,?,?,'queued',?)",
                (job_id, tag, int(heavy), data, self.clock()),
            )
        return job_id

    def claim(self, seconds=60):
        if type(seconds) is not int or not 1 <= seconds <= 3600:
            raise ValueError("lease bounds")
        guard = (
            self.governor.mode_guard() if self.governor is not None else nullcontext()
        )
        with guard:
            if not self.allowed():
                return None
            return self._claim(seconds)

    def _claim(self, seconds):
        now = self.clock()
        allow_heavy = self.allowed(True)
        reserved = False
        try:
            with self.store.transaction() as db:
                lease, reserved = self._claim_locked(db, now, seconds, allow_heavy)
            if reserved and lease is not None and lease.heavy:
                self._reserved = lease.token
                reserved = False
            return lease
        finally:
            if reserved:
                self.governor.release_heavy()

    def _claim_locked(self, db, now, seconds, allow_heavy):
        if self._gateway_stopped(db):
            return None, False
        # An expired worker might still run. Fence its results and quarantine it
        # until a trusted supervisor confirms termination before reclaim.
        db.execute(
            "UPDATE jobs SET state='orphaned' WHERE state='running' AND expires<=?",
            (now,),
        )
        available_heavy = not db.execute(
            "SELECT 1 FROM jobs WHERE heavy=1 AND state IN ('running','orphaned')"
        ).fetchone()
        allow_heavy = available_heavy and allow_heavy
        # A dispatcher without the owning governor cannot claim from a
        # queue controlled by an existing scheduler instance.
        if (
            self.governor is None
            and db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='local_scheduler_control'"
            ).fetchone()
        ):
            return None, False
        row = db.execute(
            "SELECT * FROM jobs WHERE state='queued' AND (heavy=0 OR ?) ORDER BY created,id LIMIT 1",
            (allow_heavy,),
        ).fetchone()
        if row is None:
            return None, False
        reserved = (
            bool(row["heavy"])
            and self.governor is not None
            and self.governor.reserve_heavy()
        )
        if row["heavy"] and self.governor is not None and not reserved:
            row = db.execute(
                "SELECT * FROM jobs WHERE state='queued' AND heavy=0 ORDER BY created,id LIMIT 1"
            ).fetchone()
            if row is None:
                return None, False
        token = uuid4().hex
        try:
            db.execute(
                "UPDATE jobs SET state='running',lease=?,expires=? WHERE id=?",
                (token, now + seconds, row["id"]),
            )
            return Lease(
                row["id"], token, parse(row["payload"]), row["tag"], bool(row["heavy"])
            ), reserved
        except Exception:
            if reserved:
                self.governor.release_heavy()
            raise

    def heartbeat(self, lease, seconds=60):
        if type(seconds) is not int or not 1 <= seconds <= 3600:
            raise ValueError("lease bounds")
        if not self.allowed(lease.heavy, continuing=True):
            return False
        now = self.clock()
        with self.store.transaction() as db:
            updated = db.execute(
                "UPDATE jobs SET expires=? WHERE id=? AND lease=? AND state='running' AND expires>? AND heavy=? AND tag=?",
                (
                    now + seconds,
                    lease.id,
                    lease.token,
                    now,
                    int(lease.heavy),
                    lease.tag,
                ),
            )
            return updated.rowcount == 1

    def finish(self, lease, result):
        with self.store.transaction() as db:
            row = db.execute(
                "UPDATE jobs SET state='done',result=?,lease=NULL,expires=NULL WHERE id=? AND lease=? AND state='running' AND expires>?",
                (encode(result), lease.id, lease.token, self.clock()),
            )
            if row.rowcount != 1:
                raise RuntimeError("stale lease")
        self._release(lease.token)

    def recover(self, job_id, lease_token, confirm_stopped):
        # Caller is the trusted local supervisor, never the model.
        if not callable(confirm_stopped) or not confirm_stopped(job_id, lease_token):
            raise RuntimeError("worker termination unconfirmed")
        with self.store.transaction() as db:
            row = db.execute(
                "UPDATE jobs SET state='queued',lease=NULL,expires=NULL WHERE id=? AND lease=? AND (state='orphaned' OR (state='running' AND expires<=?))",
                (job_id, lease_token, self.clock()),
            )
            if row.rowcount != 1:
                raise RuntimeError("lease no longer recoverable")
        self._release(lease_token)

    def pause(self, lease, confirm_stopped):
        if not callable(confirm_stopped) or not confirm_stopped(lease.id, lease.token):
            raise RuntimeError("worker termination unconfirmed")
        with self.store.transaction() as db:
            row = db.execute(
                "UPDATE jobs SET state='queued',lease=NULL,expires=NULL WHERE id=? AND lease=? AND state='running'",
                (lease.id, lease.token),
            )
            if row.rowcount != 1:
                raise RuntimeError("stale lease")
        self._release(lease.token)
