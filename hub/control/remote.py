"""Host-bound remote triggers over an injected outbound-only queue."""

from hmac import compare_digest
import math
import os
import re
from uuid import uuid4

from hub.contracts import Tier
from hub.errors import IntegrationUnavailable
from hub.orchestrator.schemas import digest, encode, parse
from hub.security.firewall import Source
from hub.security.gateway import EmergencyStopped
from hub.security.secrets import SecretUnavailable
from .gate import ControlDenied, IDENT


CATALOG = frozenset(
    (
        "briefing.labels",
        "desktop.kill_status",
        "media.queue_status",
        "session.revoke_self",
    )
)
ROLES = ("phone", "car", "jarvis_admin")
FIELDS = {"role", "session_id", "name", "args", "nonce", "token"}


class OutboundQueue:
    def __init__(self, allowed_hosts, *, dial=None):
        self.allowed_hosts = frozenset(allowed_hosts)
        self._dial = dial

    def poll(self, peer):
        if os.environ.get("JARVIS_TAILSCALE_ENABLE") != "1":
            raise IntegrationUnavailable("tailscale disabled")
        if type(peer) is not str or peer not in self.allowed_hosts:
            raise ControlDenied("peer denied")
        if self._dial is None:
            raise IntegrationUnavailable("tailscale transport unavailable")
        # TODO: review and authorize a real outbound transport separately.
        try:
            return self._dial(peer, direction="outbound")
        except Exception:
            raise IntegrationUnavailable("link down") from None


def _validate(envelope):
    if (
        type(envelope) is not dict
        or set(envelope) != FIELDS
        or any(type(envelope[key]) is not str for key in FIELDS - {"args"})
        or envelope["role"] not in ROLES
        or envelope["name"] not in CATALOG
        or not IDENT.fullmatch(envelope["session_id"])
        or not re.fullmatch(r"[0-9a-f]{64}", envelope["nonce"])
        or not 32 <= len(envelope["token"]) <= 128
        or type(envelope["args"]) is not dict
        or envelope["args"]
    ):
        raise ControlDenied("remote envelope denied")


class RemoteBridge:
    def __init__(self, gate, *, outbound=None):
        self.gate = gate
        self.gateway = gate.gateway
        self.store = gate.store
        self.outbound = outbound
        self._labels = None
        with self.store.transaction() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS remote_nonce (
                nonce TEXT PRIMARY KEY CHECK(length(nonce)=64), at REAL NOT NULL)""")

    def publish_briefing(self, authority, snapshot):
        """Project labels from a previously produced trusted owner briefing."""
        self.gateway.approvals.require_owner(authority)
        self.gateway.checkpoint()
        labels = {
            "home_alerts": snapshot["home_alerts"],
            "health_failures": snapshot["health_failures"],
            "completed": [
                receipt["tool"]
                for job in snapshot["completed"]
                for receipt in job["receipts"]
                if receipt["tier"] in (Tier.OPS.value, Tier.PUBLIC.value)
            ],
        }
        labels = self.gateway.screen(Source.TOOL, labels)
        self._labels = labels

    def create_session(self, authority, role, *, expires):
        self.gateway.approvals.require_owner(authority)
        if (
            role not in ROLES
            or type(expires) not in (int, float)
            or not math.isfinite(expires)
            or expires <= self.gateway.clock()
        ):
            raise ControlDenied("invalid remote session")
        self.gateway.checkpoint()
        with self.gate.lock, self.store.transaction() as db:
            self.gateway._check_stop(db)
            session = uuid4().hex
            db.execute(
                """INSERT INTO control_session
                (id,kind,status,generation,remote_role,expires)
                VALUES(?,'remote','active',?,?,?)""",
                (session, self.gate._status(db)["generation"], role, expires),
            )
        return session

    def _authenticate(self, envelope):
        _validate(envelope)
        try:
            if self.gateway.vault is None:
                raise SecretUnavailable("vault unavailable")
            expected = self.gateway.vault.inject(("remote_queue",))["remote_queue"]
            matches = compare_digest(envelope["token"].encode(), expected.encode())
        except (SecretUnavailable, UnicodeError):
            raise ControlDenied("remote authentication denied") from None
        if not matches:
            raise ControlDenied("remote authentication denied")
        # The authentication field never reaches the scanner or persistent state.
        return self.gateway.screen(
            Source.TOOL, {key: envelope[key] for key in FIELDS - {"token"}}
        )

    @staticmethod
    def _revoke(db, session, reason):
        db.execute(
            """UPDATE control_session SET status='revoked',revocation_reason=?
            WHERE id=? AND status='active'""",
            (reason, session),
        )

    def _session_denial(self, db, session, role, name):
        row = db.execute(
            "SELECT * FROM control_session WHERE id=?", (session,)
        ).fetchone()
        if not row or row["kind"] != "remote" or row["remote_role"] != role:
            return "remote session denied"
        if row["status"] != "active":
            return "remote session revoked"
        if row["expires"] is None or row["expires"] <= self.gateway.clock():
            self._revoke(db, session, "expired")
            return "remote session expired"
        try:
            self.gateway._check_stop(db)
        except EmergencyStopped:
            self._revoke(db, session, "kill_switch")
            return "emergency stop"
        status = self.gate._status(db)
        if name != "desktop.kill_status" and (
            not status["enabled"] or row["generation"] != status["generation"]
        ):
            self._revoke(db, session, "kill_switch")
            return "remote kill switch"
        return None

    def enqueue(self, envelope):
        """Authenticate a trigger and persist a token-free queued action."""
        try:
            data = self._authenticate(envelope)
            with self.gate.lock, self.store.transaction() as db:
                denial = self._session_denial(
                    db, data["session_id"], data["role"], data["name"]
                )
                if denial is None:
                    inserted = db.execute(
                        "INSERT OR IGNORE INTO remote_nonce VALUES(?,?)",
                        (data["nonce"], self.gateway.clock()),
                    ).rowcount
                    if not inserted:
                        denial = "remote nonce replay"
                    else:
                        ident = uuid4().hex
                        db.execute(
                            "INSERT INTO named_action_queue VALUES(?,NULL,?,?,?,?,'queued',NULL)",
                            (ident, data["session_id"], data["name"], "{}", digest({})),
                        )
            if denial:
                raise ControlDenied(denial)
            return ident
        except ControlDenied:
            self.gateway.audit.event("deny", "remote_ingest")
            raise

    def _execute(self, ident):
        with self.gate.lock, self.store.transaction() as db:
            row = db.execute(
                """SELECT q.*,s.remote_role FROM named_action_queue q
                JOIN control_session s ON s.id=q.session_id
                WHERE q.id=? AND s.kind='remote'""",
                (ident,),
            ).fetchone()
            if (
                not row
                or row["state"] != "queued"
                or row["name"] not in CATALOG
                or row["plan_id"] is not None
                or row["args_json"] != "{}"
                or row["args_hash"] != digest({})
            ):
                raise ControlDenied("remote action denied")
            denial = self._session_denial(
                db, row["session_id"], row["remote_role"], row["name"]
            )
            if denial:
                db.execute(
                    "UPDATE named_action_queue SET state='blocked' WHERE id=?", (ident,)
                )
            else:
                name = row["name"]
                if name == "desktop.kill_status":
                    result = self.gate._status(db)
                elif name == "media.queue_status":
                    result = {
                        "count": db.execute(
                            "SELECT count(*) FROM jobs WHERE heavy=1 AND state IN ('queued','running')"
                        ).fetchone()[0]
                    }
                elif name == "briefing.labels":
                    if self._labels is None:
                        raise IntegrationUnavailable("briefing labels unavailable")
                    result = parse(encode(self._labels))
                else:
                    self._revoke(db, row["session_id"], "owner")
                    result = {"status": "revoked"}
                receipt = {
                    "action_id": ident,
                    "tool": name,
                    "actor": "jarvis",
                    "tier": Tier.OPS.value,
                    "result": result,
                    "result_hash": digest(result),
                }
                self.gateway.ensure_secret_free(receipt)
                self.gateway._check_stop(db)
                db.execute(
                    "INSERT INTO actions VALUES(?,?,'done',?)",
                    (ident, row["args_hash"], encode(receipt)),
                )
                db.execute(
                    "UPDATE named_action_queue SET state='done' WHERE id=?", (ident,)
                )
        if denial:
            self.gateway.audit.event("deny", "remote_action")
            raise ControlDenied(denial)
        self.gateway.audit.event("allow", "remote_action")
        return receipt

    def ingest(self, envelope):
        ident = self.enqueue(envelope)
        self.gateway.checkpoint()
        return self._execute(ident)

    def poll(self, peer):
        if self.outbound is None:
            raise IntegrationUnavailable("remote queue unavailable")
        self.gateway.checkpoint()
        return self.ingest(self.outbound.poll(peer))
