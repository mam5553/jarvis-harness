"""Owner-only briefing over the isolated hub; never a model tool."""

from dataclasses import asdict, replace
from datetime import datetime
import os
from pathlib import Path
import re
import tempfile
from uuid import uuid4

from hub.contracts import Tier
from hub.orchestrator.schemas import digest, encode, parse
from hub.security.approvals import Action, ApprovalDenied
from hub.stage1a import load_settings


BRIEFING_COMMAND = "hey jarvis, what's going on?"


class Briefing:
    def __init__(self, hub, settings_path, *, private_vault=None, home_alerts=None):
        self.hub = hub
        self.store = hub.store
        self.approvals = hub.gateway.approvals
        self.settings_path = Path(settings_path)
        self.private_vault = private_vault
        self.home_alerts = home_alerts
        with self.store.transaction() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS approval_queue (
                id TEXT PRIMARY KEY, action TEXT NOT NULL, payload TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS health_failures (
                day TEXT PRIMARY KEY, failures TEXT NOT NULL)""")

    def queue(self, action, payload):
        if action.payload_hash != digest(payload):
            raise ValueError("action payload mismatch")
        self.hub.gateway.ensure_secret_free(payload)
        with self.store.transaction() as db:
            db.execute(
                "INSERT INTO approval_queue(id,action,payload) VALUES(?,?,?)",
                (action.id, encode(asdict(action)), encode(payload)),
            )

    def approve(self, authority, ident):
        self.approvals.require_owner(authority)
        self.hub.gateway.checkpoint()
        with self.store.transaction() as db:
            row = db.execute(
                "SELECT * FROM approval_queue WHERE id=?", (ident,)
            ).fetchone()
        if not row:
            raise ApprovalDenied("unknown queued action")
        action = Action(**parse(row["action"]))
        if action.id != ident or action.payload_hash != digest(parse(row["payload"])):
            raise ApprovalDenied("queued action binding mismatch")
        return self.approvals.issue(
            authority, action, expires_at=self.approvals.clock() + 3600
        )

    def provider_status(self):
        usage = self.hub.usage
        now = usage.clock()
        with self.store.transaction() as db:
            result = {}
            for name, limit in usage.limits.items():
                windows = usage.status(db, name, now)
                cooldown = db.execute(
                    "SELECT until FROM cooldown WHERE provider=?", (name,)
                ).fetchone()
                warnings = []
                if name not in self.hub.router.authorized:
                    warnings.append("Provider disabled")
                if any(cap == 0 or used * 100 >= cap * 85 for used, cap in windows):
                    warnings.append(
                        "Allocation unavailable or conservation threshold reached"
                    )
                if cooldown and cooldown[0] > now:
                    warnings.append("Provider cooling down")
                result[name] = {
                    "percent": limit.percent,
                    "windows": windows,
                    "warnings": warnings,
                }
            return result

    def set_percent(self, authority, provider, percent):
        self.approvals.require_owner(authority)
        self.hub.gateway.checkpoint()
        if type(percent) is not int or not 0 <= percent <= 100:
            raise ValueError("percentage must be an integer from 0 to 100")
        with self.store.transaction():
            limits, _, _ = load_settings(self.settings_path)
            if provider not in limits:
                raise ValueError("unknown provider")
            source = self.settings_path.read_text(encoding="utf8")
            pattern = (
                rf"(?m)(^\[providers\.{re.escape(provider)}\][^\[]*?^percent\s*=\s*)\d+"
            )
            updated, count = re.subn(pattern, lambda m: m[1] + str(percent), source)
            if count != 1:
                raise ValueError("allocation setting unavailable")
            # Preserve all other settings and publish atomically.
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf8", dir=self.settings_path.parent, delete=False
            ) as temp:
                temp.write(updated)
                pending = Path(temp.name)
            try:
                validated, _, _ = load_settings(pending)
                if validated[provider] != replace(limits[provider], percent=percent):
                    raise ValueError("allocation mismatch")
                os.replace(pending, self.settings_path)
                self.hub.usage.limits = validated
            finally:
                pending.unlink(missing_ok=True)

    def command(self, authority, request, now=None):
        if request.strip().casefold() != BRIEFING_COMMAND:
            raise ValueError("unknown briefing command")
        return self.snapshot(authority, now)

    def snapshot(self, authority, now=None):
        self.approvals.require_owner(authority)
        self.hub.gateway.checkpoint()
        now = now or datetime.now()
        completed = []
        with self.store.transaction() as db:
            for row in db.execute("SELECT id,result FROM jobs WHERE state='done'"):
                result = parse(row["result"])
                receipts = result.get("receipts", [])
                if (
                    result.get("status") != "complete"
                    or result.get("degraded")
                    or not receipts
                ):
                    continue
                verified = []
                for receipt in receipts:
                    stored = db.execute(
                        "SELECT receipt FROM actions WHERE id=? AND state='done'",
                        (receipt["action_id"],),
                    ).fetchone()
                    if (
                        not stored
                        or parse(stored[0]) != receipt
                        or digest(receipt["result"]) != receipt["result_hash"]
                    ):
                        break
                    verified.append(
                        {
                            key: receipt[key]
                            for key in ("action_id", "tool", "result_hash", "tier")
                        }
                    )
                else:
                    completed.append({"job": row["id"], "receipts": verified})
            queue = [
                {
                    "id": row["id"],
                    "action": parse(row["action"]),
                    "payload": parse(row["payload"]),
                }
                for row in db.execute(
                    """SELECT q.* FROM approval_queue q
                    LEFT JOIN gateway_approvals a ON a.action_id=q.id
                    WHERE a.id IS NULL OR (a.used=0 AND a.expires<=?)""",
                    (self.approvals.clock(),),
                )
            ]
            failures = []
            if 5 <= now.hour < 12:
                row = db.execute(
                    "SELECT failures FROM health_failures WHERE day=?",
                    (now.date().isoformat(),),
                ).fetchone()
                if row:
                    failures = parse(row[0])
        # Trusted host supplies isolated Tier 1 records. No model, tool or egress path.
        private = {
            "reminders": [],
            "medication_alerts": [],
            "status": "Local vault unavailable",
        }
        if self.private_vault is not None:
            private = self.private_vault.read_briefing(authority)
        return {
            "completed": completed,
            "approval_queue": queue,
            "private": private,
            "home_alerts": self.home_alerts()
            if self.home_alerts
            else ["Home adapter unavailable"],
            "providers": self.provider_status(),
            "health_failures": failures,
        }

    def new_action(self, tool, kind, payload):
        return Action(
            uuid4().hex,
            "jarvis",
            Tier.PRIVATE.value,
            tool,
            kind,
            "local",
            digest(payload),
        )


class LocalBriefingVault:
    """Encrypted isolated Tier 1 records provisioned only by the trusted owner."""

    def __init__(self, approvals, key):
        from hub.security.secrets import SecretVault

        self.approvals = approvals
        self._vault = SecretVault(key)

    def write(self, authority, reminders, medication_alerts):
        self.approvals.require_owner(authority)
        for records in (reminders, medication_alerts):
            if type(records) is not list or any(
                type(item) is not str or not item for item in records
            ):
                raise ValueError("private records must be lists of text")
        self._vault.put(
            "briefing",
            encode({"reminders": reminders, "medication_alerts": medication_alerts}),
        )

    def read_briefing(self, authority):
        self.approvals.require_owner(authority)
        return parse(self._vault.inject(("briefing",))["briefing"])
