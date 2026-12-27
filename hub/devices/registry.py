"""Local fixture device state and Stage 1 approval enforcement."""

from uuid import uuid4

from hub.contracts import Tier
from hub.devices.pairing import admit, command_request
from hub.devices.policy import CLASSES
from hub.orchestrator.schemas import digest, encode, parse
from hub.security.approvals import Action, ApprovalDenied
from hub.security.firewall import Source
from hub.security.gateway import GatewayDenied


class Registry:
    def __init__(self, gateway, clock=None):
        self.gateway = gateway
        self.store = gateway.store
        self.approvals = gateway.approvals
        self.clock = clock or gateway.clock
        with self.store.transaction() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS device_meta (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                pairing INTEGER NOT NULL CHECK(pairing IN (0,1)))""")
            db.execute("INSERT OR IGNORE INTO device_meta VALUES(1,0)")
            db.execute("""CREATE TABLE IF NOT EXISTS device (
                id TEXT PRIMARY KEY, name TEXT NOT NULL, fingerprint TEXT NOT NULL,
                device_class TEXT NOT NULL, permission TEXT NOT NULL, status TEXT NOT NULL,
                last_seen REAL NOT NULL, source TEXT NOT NULL)""")
            # Revoked identities remain as history; only one non-revoked pairing per fingerprint.
            db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS device_active_fp
                ON device(fingerprint) WHERE status != 'revoked'""")
            db.execute("""CREATE TABLE IF NOT EXISTS device_revocation (
                id TEXT PRIMARY KEY, device_id TEXT NOT NULL, at REAL NOT NULL)""")

    def _pairing(self, db):
        if not db.execute(
            "SELECT pairing FROM device_meta WHERE singleton=1"
        ).fetchone()[0]:
            raise GatewayDenied("pairing disabled")

    def _set_pairing(self, authority, enabled):
        self.approvals.require_owner(authority)
        with self.store.transaction() as db:
            db.execute("UPDATE device_meta SET pairing=? WHERE singleton=1", (enabled,))

    def enable_pairing(self, authority):
        self._set_pairing(authority, 1)

    def disable_pairing(self, authority):
        self._set_pairing(authority, 0)

    def admit(self, advertisement):
        with self.store.transaction() as db:
            self._pairing(db)
        return self.gateway.screen(Source.TOOL, admit(advertisement))

    def pairing_action(self, advertisement, action_id=None):
        ad = self.admit(advertisement)
        payload = {**ad, "permission": CLASSES[ad["device_class"]][0]}
        return Action(
            action_id or uuid4().hex,
            "jarvis",
            Tier.OPS.value,
            "devices.pair",
            "sensitive_device",
            "pair:" + ad["fingerprint"],
            digest(payload),
        )

    def commit_pair(self, authority, action, approval_id, advertisement):
        self.approvals.require_owner(authority)
        self.gateway.checkpoint()
        ad = self.admit(advertisement)
        if (
            type(action) is not Action
            or action != self.pairing_action(ad, action.id)
            or not approval_id
        ):
            raise ApprovalDenied("invalid pairing binding")
        ident = uuid4().hex
        with self.store.transaction() as db:
            self.gateway._check_stop(db)
            self._pairing(db)
            if db.execute(
                "SELECT 1 FROM device WHERE name=? AND fingerprint!=?",
                (ad["name"], ad["fingerprint"]),
            ).fetchone():
                raise GatewayDenied("spoofed_identity")
            if db.execute(
                "SELECT 1 FROM device WHERE fingerprint=? AND status!='revoked'",
                (ad["fingerprint"],),
            ).fetchone():
                raise GatewayDenied("already paired")
            self.approvals.consume(db, action, approval_id)
            db.execute(
                "INSERT INTO device VALUES(?,?,?,?,?,'active',?,?)",
                (
                    ident,
                    ad["name"],
                    ad["fingerprint"],
                    ad["device_class"],
                    CLASSES[ad["device_class"]][0],
                    self.clock(),
                    ad["source"],
                ),
            )
            self.gateway.audit.event("allow", "device_pair")
        return ident

    def revoke(self, authority, device_id):
        self.approvals.require_owner(authority)
        with self.store.transaction() as db:
            if (
                db.execute(
                    "UPDATE device SET status='revoked' WHERE id=? AND status!='revoked'",
                    (device_id,),
                ).rowcount
                != 1
            ):
                raise GatewayDenied("missing or revoked device")
            db.execute(
                "INSERT INTO device_revocation VALUES(?,?,?)",
                (uuid4().hex, device_id, self.clock()),
            )
            self.gateway.audit.event("allow", "device_revoke")

    def refresh(self, device_id, advertisement):
        ad = self.admit(advertisement)
        with self.store.transaction() as db:
            self._pairing(db)
            row = self._identity(db, device_id, ad["fingerprint"])
            if any(row[key] != ad[key] for key in ("name", "device_class", "source")):
                raise GatewayDenied("spoofed_identity")
            if row["status"] == "revoked":
                raise GatewayDenied("revoked")
            db.execute(
                "UPDATE device SET status='active', last_seen=? WHERE id=?",
                (self.clock(), device_id),
            )

    @staticmethod
    def _identity(db, device_id, fingerprint):
        row = db.execute("SELECT * FROM device WHERE id=?", (device_id,)).fetchone()
        if row is None:
            raise GatewayDenied("unpaired")
        if row["fingerprint"] != fingerprint:
            raise GatewayDenied("spoofed_identity")
        return row

    @staticmethod
    def _expire(db, now):
        db.execute(
            "UPDATE device SET status='stale' WHERE status='active' AND last_seen+300<?",
            (now,),
        )

    def records(self, now=None):
        with self.store.transaction() as db:
            self._expire(db, self.clock() if now is None else now)
            return [dict(row) for row in db.execute("SELECT * FROM device ORDER BY id")]

    def read(self, actor, device_id, fingerprint):
        return self.command(
            actor,
            {
                "device_id": device_id,
                "fingerprint": fingerprint,
                "command": "status",
                "params": {},
            },
        )

    def command_action(self, request, action_id=None):
        request = command_request(request)
        with self.store.transaction() as db:
            row = self._identity(db, request["device_id"], request["fingerprint"])
        kind = CLASSES[row["device_class"]][2]
        return Action(
            action_id or uuid4().hex,
            "jarvis",
            Tier.OPS.value,
            "devices.command",
            kind,
            "device:" + row["fingerprint"],
            digest(request),
        )

    def command(self, actor, request, approval_id=None):
        try:
            return self._command(actor, request, approval_id)
        except (GatewayDenied, ApprovalDenied):
            self.gateway.audit.event("deny", "device_command")
            raise

    def _command(self, actor, request, approval_id):
        if actor != "jarvis":
            raise GatewayDenied("device actor denied")
        self.gateway.checkpoint()
        request = self.gateway.screen(Source.TOOL, command_request(request))
        # Commit staleness even when the subsequent command must be denied.
        with self.store.transaction() as db:
            self._identity(db, request["device_id"], request["fingerprint"])
            self._expire(db, self.clock())
        with self.store.transaction() as db:
            self.gateway._check_stop(db)
            row = self._identity(db, request["device_id"], request["fingerprint"])
            if row["status"] != "active" or row["last_seen"] + 300 < self.clock():
                raise GatewayDenied(
                    row["status"] if row["status"] != "active" else "stale"
                )
            permission, commands, kind = CLASSES[row["device_class"]]
            if row["permission"] != permission:
                raise GatewayDenied("invalid stored permission")
            command = request["command"]
            result = {
                "state": "ok",
                "device_class": row["device_class"],
                "permission": permission,
            }
            if command == "status":
                return result
            if command not in commands:
                raise GatewayDenied("wrong class command")
            hashed = digest(request)
            if kind:
                grant = db.execute(
                    "SELECT action_id FROM gateway_approvals WHERE id=?", (approval_id,)
                ).fetchone()
                if not grant:
                    raise ApprovalDenied("approval absent")
                action_id = grant["action_id"]
                action = Action(
                    action_id,
                    actor,
                    Tier.OPS.value,
                    "devices.command",
                    kind,
                    "device:" + row["fingerprint"],
                    hashed,
                )
                self.approvals.consume(db, action, approval_id)
            else:
                action_id = digest({"tool": "devices.command", "request": request})
            old = db.execute(
                "SELECT * FROM actions WHERE id=?", (action_id,)
            ).fetchone()
            if old:
                if kind or old["payload_hash"] != hashed or old["state"] != "done":
                    raise GatewayDenied("action already attempted")
                return parse(old["receipt"])
            # Fixture-only execution: record a local receipt, with no transport or payload body.
            receipt = {
                "action_id": action_id,
                "tool": "devices.command",
                "result": result,
                "result_hash": digest(result),
                "tier": Tier.OPS.value,
            }
            db.execute(
                "INSERT INTO actions VALUES(?,?,'done',?)",
                (action_id, hashed, encode(receipt)),
            )
            self.gateway.audit.event("allow", "device_command")
            return receipt
