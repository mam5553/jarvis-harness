"""Owner-latched control over isolated, host-created sessions."""

from contextlib import contextmanager
import re
import threading
from uuid import uuid4

from hub.security.gateway import GatewayDenied


class ControlDenied(GatewayDenied):
    pass


class DesktopControlOff(ControlDenied):
    pass


ORIGIN = re.compile(r"https://[a-z0-9.-]{1,245}")
IDENT = re.compile(r"[0-9a-f]{32}")


class DesktopGate:
    def __init__(self, gateway, revoker):
        self.gateway = gateway
        self.store = gateway.store
        self.revoker = revoker
        self.lock = threading.RLock()
        self.ensure(self.store)

    @staticmethod
    def ensure(store):
        with store.transaction() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS desktop_control (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
                generation INTEGER NOT NULL CHECK(generation>=0))""")
            db.execute("INSERT OR IGNORE INTO desktop_control VALUES(1,0,0)")
            db.execute("""CREATE TABLE IF NOT EXISTS control_session (
                id TEXT PRIMARY KEY CHECK(length(id)=32),
                kind TEXT NOT NULL CHECK(kind IN ('browser','desktop','voice','remote')),
                status TEXT NOT NULL CHECK(status IN ('active','revoked')),
                generation INTEGER NOT NULL,
                remote_role TEXT CHECK(remote_role IN ('phone','car','jarvis_admin')),
                origin TEXT, expires REAL)""")
            if "revocation_reason" not in {
                row["name"] for row in db.execute("PRAGMA table_info(control_session)")
            }:
                db.execute("""ALTER TABLE control_session ADD COLUMN revocation_reason TEXT
                    CHECK(revocation_reason IN ('owner','kill_switch','expired'))""")
            db.execute("""CREATE TABLE IF NOT EXISTS voice_plan (
                id TEXT PRIMARY KEY CHECK(length(id)=32), session_id TEXT NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('streaming','sealed')),
                transcript_sha256 TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS named_action_queue (
                id TEXT PRIMARY KEY CHECK(length(id)=32), plan_id TEXT,
                session_id TEXT NOT NULL, name TEXT NOT NULL, args_json TEXT NOT NULL,
                args_hash TEXT NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('queued','blocked','done','link_down')),
                lease TEXT)""")

    @staticmethod
    def _status(db):
        row = db.execute("SELECT enabled,generation FROM desktop_control").fetchone()
        return {"enabled": bool(row["enabled"]), "generation": row["generation"]}

    def status(self):
        with self.store.transaction() as db:
            return self._status(db)

    def on(self, authority):
        self.gateway.approvals.require_owner(authority)
        with self.lock:
            if self.gateway.stopped():
                self.gateway.resume(authority)
            self.gateway.checkpoint()
            with self.store.transaction() as db:
                self.gateway._check_stop(db)
                db.execute(
                    "UPDATE desktop_control SET enabled=1,generation=generation+1"
                )
            self.gateway.audit.event("allow", "desktop_on")

    def off(self, authority):
        self.gateway.approvals.require_owner(authority)
        with self.lock:
            with self.store.transaction() as db:
                db.execute(
                    "UPDATE desktop_control SET enabled=0,generation=generation+1"
                )
            try:
                self.revoker.close_capture()
            finally:
                self.revoker.close_input()
            self.gateway.audit.event("allow", "desktop_off")

    def create_session(self, authority, kind, *, origin=None):
        self.gateway.approvals.require_owner(authority)
        if (
            kind not in ("browser", "desktop", "voice")
            or (
                kind == "browser"
                and (type(origin) is not str or not ORIGIN.fullmatch(origin))
            )
            or (kind != "browser" and origin is not None)
        ):
            raise ControlDenied("invalid session")
        self.gateway.ensure_secret_free(origin)
        with self.lock, self.store.transaction() as db:
            self.gateway._check_stop(db)
            status = self._status(db)
            if not status["enabled"]:
                raise DesktopControlOff("desktop control off")
            session = uuid4().hex
            db.execute(
                "INSERT INTO control_session (id,kind,status,generation,origin) VALUES(?,?,'active',?,?)",
                (session, kind, status["generation"], origin),
            )
            return session

    def revoke(self, authority, session):
        self.gateway.approvals.require_owner(authority)
        with self.lock, self.store.transaction() as db:
            db.execute(
                "UPDATE control_session SET status='revoked',revocation_reason='owner' WHERE id=? AND status='active'",
                (session,),
            )

    def _assert_open(self, db, session, capability, kind=None):
        if capability not in ("capture", "input"):
            raise ControlDenied("unknown capability")
        status = self._status(db)
        if not status["enabled"]:
            raise DesktopControlOff("desktop control off")
        row = db.execute(
            "SELECT * FROM control_session WHERE id=?", (session,)
        ).fetchone()
        if (
            not row
            or row["status"] != "active"
            or row["kind"] == "remote"
            or (kind and row["kind"] != kind)
        ):
            raise ControlDenied("session denied")
        if row["generation"] != status["generation"]:
            raise DesktopControlOff("stale generation")
        if row["expires"] is not None and row["expires"] <= self.gateway.clock():
            raise ControlDenied("session expired")
        return row

    @contextmanager
    def access(self, session, capability, kind=None):
        try:
            with self.lock:
                self.gateway.checkpoint()
                with self.store.transaction() as db:
                    self.gateway._check_stop(db)
                    yield db, self._assert_open(db, session, capability, kind)
        except GatewayDenied:
            self.gateway.audit.event("deny", "control_access")
            raise

    def assert_open(self, session, capability):
        with self.access(session, capability):
            return True
