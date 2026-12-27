"""One-use owner grants in the existing isolated SQLite store."""

from dataclasses import asdict, dataclass
import math
import time
from uuid import uuid4

from hub.orchestrator.schemas import digest


@dataclass(frozen=True)
class Action:
    id: str
    actor: str
    tier: str
    tool: str
    kind: str
    destination: str
    payload_hash: str

    @property
    def binding(self):
        return digest(asdict(self))


class ApprovalDenied(RuntimeError):
    pass


class Approvals:
    def __init__(self, store, owner_authority=None, clock=time.time):
        self.store = store
        self._owner_authority = owner_authority
        self.clock = clock
        with store.transaction() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS gateway_approvals (
                id TEXT PRIMARY KEY, action_id TEXT UNIQUE NOT NULL, binding TEXT NOT NULL,
                expires REAL NOT NULL, used INTEGER NOT NULL DEFAULT 0 CHECK(used IN (0,1))
            )""")

    def require_owner(self, authority):
        if self._owner_authority is None or authority is not self._owner_authority:
            raise ApprovalDenied("trusted human approval required")

    def issue(self, authority, action, *, expires_at):
        self.require_owner(authority)
        now = self.clock()
        if (
            type(action) is not Action
            or type(expires_at) not in (int, float)
            or not math.isfinite(expires_at)
            or not now < expires_at <= now + 3600
        ):
            raise ApprovalDenied("invalid action or approval expiry")
        ident = uuid4().hex
        with self.store.transaction() as db:
            if db.execute("SELECT 1 FROM actions WHERE id=?", (action.id,)).fetchone():
                raise ApprovalDenied("action already attempted")
            old = db.execute(
                "SELECT binding,expires,used FROM gateway_approvals WHERE action_id=?",
                (action.id,),
            ).fetchone()
            if old:
                if (
                    old["binding"] != action.binding
                    or old["used"]
                    or old["expires"] > now
                ):
                    raise ApprovalDenied("approval already issued or consumed")
                db.execute(
                    "UPDATE gateway_approvals SET id=?,expires=? WHERE action_id=?",
                    (ident, expires_at, action.id),
                )
            else:
                db.execute(
                    "INSERT INTO gateway_approvals(id,action_id,binding,expires) VALUES(?,?,?,?)",
                    (ident, action.id, action.binding, expires_at),
                )
        return ident

    def consume(self, db, action, approval_id=None):
        row = db.execute(
            "SELECT * FROM gateway_approvals WHERE action_id=?", (action.id,)
        ).fetchone()
        if (
            not row
            or row["binding"] != action.binding
            or row["used"]
            or row["expires"] <= self.clock()
            or (approval_id is not None and row["id"] != approval_id)
        ):
            raise ApprovalDenied("approval absent, expired, mutated or consumed")
        updated = db.execute(
            "UPDATE gateway_approvals SET used=1 WHERE id=? AND used=0", (row["id"],)
        )
        if updated.rowcount != 1:
            raise ApprovalDenied("approval consumed")
