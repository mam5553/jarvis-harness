"""Deterministic gateway for all registered isolated MCP-style tool calls."""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import stat
import threading
import time
from types import MappingProxyType
import unicodedata
from urllib.parse import urlsplit

from hub.contracts import Tier
from hub.errors import IntegrationUnavailable
from hub.orchestrator.schemas import (
    compact_size,
    digest,
    encode,
    object_fields,
    parse,
    string,
)
from .approvals import Action, ApprovalDenied, Approvals
from .firewall import Firewall, ScreeningDenied, Source
from .secrets import SecretUnavailable


SENSITIVE = frozenset(
    {
        "send",
        "post",
        "spend",
        "signup",
        "wallet",
        "destructive",
        "sensitive_device",
        "zero_retention",
    }
)
RANK = {tier: rank for rank, tier in enumerate(Tier)}

# Owner-authorized public search endpoints (DuckDuckGo only, standing rule).
PUBLIC_SEARCH = frozenset(
    {
        "https://html.duckduckgo.com/html/",
        "https://lite.duckduckgo.com/lite/",
    }
)
LOCAL_SEARCH_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
# An outbound query leaves the device, so it is held to the public tier: owner
# contact details, account identifiers and owner-linked money facts stay here.
PRIVATE_OUTBOUND = re.compile(
    r"[\w.+-]+@[\w.-]+\.[a-z]{2,}"
    r"|\b\d{3}-\d{2}-\d{4}\b|\b(?:\d[ -]?){13,19}\b"
    r"|(?<!\w)(?:\+?\d[ .-]?)?\(?\d{3}\)?[ .-]?\d{3}[ .-]?\d{4}(?!\w)"
    r"|\b(?:my|our)\s+(?:\w+\s+){0,2}"
    r"(?:account|accounts|balance|balances|debt|debts|income|salary|"
    r"wallet|wallets|routing|password|passphrase|ssn)\b"
    r"|\b(?:i|we)\s+(?:owe|earn|make|made|have|hold)\b[^.\n]{0,20}[$£€]\s*\d",
    re.I,
)


class GatewayDenied(IntegrationUnavailable):
    pass


class EmergencyStopped(GatewayDenied):
    pass


@dataclass(frozen=True, repr=False)
class ToolContext:
    destination: str
    egress: str | None
    secrets: object
    checkpoint: object


class Audit:
    def __init__(self, path):
        self.path = Path(path)
        self.lock = threading.Lock()

    def event(self, event, reason):
        # Only fixed gateway codes; never include arguments, actor IDs, output or exception text.
        line = (
            json.dumps(
                {"time": time.time(), "event": event, "reason": reason},
                separators=(",", ":"),
            )
            + "\n"
        ).encode()
        with self.lock:
            if self.path.is_symlink():
                raise OSError("unsafe audit target")
            fd = os.open(
                self.path,
                os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode) or os.write(fd, line) != len(
                    line
                ):
                    raise OSError("audit write failed")
                os.fsync(fd)
            finally:
                os.close(fd)


class Gateway:
    def __init__(
        self,
        store,
        *,
        principals=None,
        egress=(),
        firewall=None,
        vault=None,
        owner_authority=None,
        rate_limit=30,
        clock=time.time,
    ):
        if type(rate_limit) is not int or not 1 <= rate_limit <= 1000:
            raise ValueError("invalid gateway rate limit")
        self.store = store
        self.clock = clock
        self.rate_limit = rate_limit
        self.principals = MappingProxyType(
            {
                actor: frozenset(tiers)
                for actor, tiers in (
                    principals if principals is not None else {"jarvis": tuple(Tier)}
                ).items()
            }
        )
        for actor, tiers in self.principals.items():
            string(actor, 80)
            if (
                not tiers
                or any(type(tier) is not Tier for tier in tiers)
                or (Tier.PRIVATE in tiers and actor != "jarvis")
            ):
                raise ValueError("invalid principal policy")
        self.egress = frozenset(egress)
        for destination in self.egress:
            parsed = urlsplit(destination)
            if (
                parsed.scheme != "https"
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
                or parsed.fragment
            ):
                raise ValueError("invalid exact egress destination")
        self.firewall = firewall if firewall is not None else Firewall()
        self.vault = vault
        self.approvals = Approvals(store, owner_authority, clock)
        self.audit = Audit(store.path.with_name(store.path.name + ".gateway.jsonl"))
        self._registry = None
        self._stop = threading.Event()
        self._control = threading.Lock()
        with store.transaction() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS gateway_state (singleton INTEGER PRIMARY KEY CHECK(singleton=1), stopped INTEGER NOT NULL CHECK(stopped IN (0,1)))"
            )
            db.execute("INSERT OR IGNORE INTO gateway_state VALUES(1,0)")
            db.execute(
                "CREATE TABLE IF NOT EXISTS gateway_rate (actor TEXT NOT NULL, tool TEXT NOT NULL, window INTEGER NOT NULL, count INTEGER NOT NULL, PRIMARY KEY(actor,tool))"
            )

    def bind(self, tools):
        if self._registry is not None:
            raise ValueError("gateway registry already bound")
        for tool in tools.values():
            self.ensure_secret_free(
                {
                    "name": tool.name,
                    "description": tool.description,
                    "domain": tool.domain,
                    "arguments": tool.arguments,
                    "destination": tool.destination,
                    "egress": tool.egress,
                }
            )
        self._registry = MappingProxyType(dict(tools))

    def stop(self):
        with self._control:
            self._stop.set()
            try:
                self.audit.event("stop", "emergency_stop")
            finally:
                with self.store.transaction() as db:
                    db.execute("UPDATE gateway_state SET stopped=1 WHERE singleton=1")

    def resume(self, authority):
        self.approvals.require_owner(authority)
        with self._control:
            self.audit.event("allow", "owner_resume")
            with self.store.transaction() as db:
                db.execute("UPDATE gateway_state SET stopped=0 WHERE singleton=1")
            self._stop.clear()

    def _check_stop(self, db):
        state = db.execute(
            "SELECT stopped FROM gateway_state WHERE singleton=1"
        ).fetchone()
        if self._stop.is_set() or not state or state[0]:
            raise EmergencyStopped("emergency stop")

    def checkpoint(self):
        if self._stop.is_set():
            raise EmergencyStopped("emergency stop")
        with self.store.transaction() as db:
            self._check_stop(db)
        return True

    def stopped(self):
        try:
            self.checkpoint()
        except EmergencyStopped:
            return True
        return False

    def ensure_secret_free(self, data):
        if self.vault is not None and self.vault.contains_secret(data):
            raise SecretUnavailable("secret exposure blocked")

    def _screen_data(self, source, data, *, required=False):
        data = parse(encode(data))
        self.ensure_secret_free(data)
        return self.firewall.screen(source, data, required=required)

    def screen(self, source, data, *, required=False):
        try:
            return self._screen_data(source, data, required=required)
        except (ScreeningDenied, SecretUnavailable):
            self.audit.event("deny", "input_screening")
            raise GatewayDenied("untrusted input blocked") from None

    def outbound(self, destination, query, *, actor="jarvis", tool="research.search"):
        """Authorize one public-data query leaving this process.

        Live research does not go through the bound tool registry, so this is
        its gateway boundary: emergency stop, authorized destination, the
        public-data restriction on the query itself, secret screening, the
        per-tool rate limit and an audit line. A loopback search index is not
        egress, but its query is held to the same policy.
        """
        reason = "policy"
        try:
            self.checkpoint()
            if type(destination) is not str or not re.fullmatch(
                r"[\x21-\x7e]+", destination
            ):
                raise GatewayDenied("outbound destination not permitted")
            parsed = urlsplit(destination)
            local = (
                parsed.scheme in ("http", "https")
                and parsed.hostname in LOCAL_SEARCH_HOSTS
            )
            if not local and destination not in (self.egress | PUBLIC_SEARCH):
                raise GatewayDenied("outbound destination not permitted")
            reason = "screening"
            string(query, 240)
            self.ensure_secret_free(query)
            normalized = "".join(
                c
                for c in unicodedata.normalize("NFKC", query)
                if unicodedata.category(c) != "Cf"
            )
            self.ensure_secret_free(normalized)
            if PRIVATE_OUTBOUND.search(query) or PRIVATE_OUTBOUND.search(normalized):
                raise GatewayDenied("private data cannot leave the device")
            self.firewall.screen(Source.AGENT, query)
            reason = "policy"
            with self.store.transaction() as db:
                self._check_stop(db)
                self._rate(db, actor, tool)
            self.audit.event("allow", "outbound_dispatch")
            return query
        except Exception as err:
            try:
                self.audit.event(
                    "deny",
                    "emergency_stop" if isinstance(err, EmergencyStopped) else reason,
                )
            except OSError:
                raise GatewayDenied("gateway audit unavailable") from None
            if isinstance(err, EmergencyStopped):
                raise EmergencyStopped("emergency stop") from None
            raise GatewayDenied("gateway denied: " + reason) from None

    def visible(self, tool, actor, tier, domains):
        return (
            type(tier) is Tier
            and tier in self.principals.get(actor, ())
            and tier in tool.tiers
            and (tool.actors is None or actor in tool.actors)
            and tool.domain in domains
            and (tool.data_tier is None or RANK[tier] <= RANK[tool.data_tier])
            and (
                tool.egress is None
                or (tier is not Tier.PRIVATE and tool.egress in self.egress)
            )
        )

    def _prepare(
        self, job, name, args, actor, tier, domains, discovered, *, charge=False
    ):
        tool = (
            self._registry.get(name)
            if type(name) is str and self._registry is not None
            else None
        )
        if (
            tool is None
            or name not in discovered
            or not self.visible(tool, actor, tier, domains)
        ):
            raise GatewayDenied("tool, tier or destination not permitted")
        if charge:
            with self.store.transaction() as db:
                self._check_stop(db)
                self._rate(db, actor, name)
        string(job, 128)
        object_fields(args, tool.arguments)
        for field, expected in zip(
            tool.arguments, tool.argument_types or (str,) * len(tool.arguments)
        ):
            value = args[field]
            if type(value) is not expected:
                raise ValueError("argument type mismatch")
            if expected is str:
                string(value)
            elif expected is int and not -(2**63) <= value < 2**63:
                raise ValueError("integer argument out of bounds")
        if compact_size(args) > 8000:
            raise ValueError("arguments exceed bound")
        args = parse(encode(args))
        if (
            tool.destination_argument is not None
            and args[tool.destination_argument] != tool.destination
        ):
            raise GatewayDenied("action destination mismatch")
        for field in ("url", "uri", "host", "endpoint", "destination"):
            if field in args and args[field] not in (tool.destination, tool.egress):
                raise GatewayDenied("dynamic destination denied")
        self.ensure_secret_free(args)
        if tool.egress is not None or tool.source is not Source.TOOL:
            self.firewall.require_classifier()
        self.firewall.screen(Source.AGENT, args)
        payload = {"tool": name, "args": args, "tier": tier.value}
        # Retain existing Stage 1A idempotency keys for local read-only calls.
        if actor != "jarvis" or tool.contextual:
            payload.update(
                actor=actor,
                kind=tool.kind,
                destination=tool.destination,
                egress=tool.egress,
            )
        action = Action(
            digest({"job": job, "payload": payload}),
            actor,
            tier.value,
            name,
            tool.kind,
            tool.destination,
            digest(payload),
        )
        return tool, args, action

    def prepare_action(self, job, name, args, actor, tier, domains, discovered):
        return self._prepare(job, name, args, actor, tier, domains, discovered)[2]

    def _rate(self, db, actor, tool):
        window = int(self.clock() // 60)
        row = db.execute(
            "SELECT window,count FROM gateway_rate WHERE actor=? AND tool=?",
            (actor, tool),
        ).fetchone()
        count = row["count"] if row and row["window"] >= window else 0
        if count >= self.rate_limit:
            raise GatewayDenied("rate limit exceeded")
        db.execute(
            "INSERT INTO gateway_rate VALUES(?,?,?,?) ON CONFLICT(actor,tool) DO UPDATE SET window=excluded.window,count=excluded.count",
            (actor, tool, max(window, row["window"]) if row else window, count + 1),
        )

    def invoke(
        self, job, name, args, actor, tier, domains, discovered, approval_id=None
    ):
        reason = "policy"
        try:
            self.checkpoint()
            tool, args, action = self._prepare(
                job, name, args, actor, tier, domains, discovered, charge=True
            )
            reason = "authorization"
            with self.store.transaction() as db:
                self._check_stop(db)
                row = db.execute(
                    "SELECT * FROM actions WHERE id=?", (action.id,)
                ).fetchone()
                if tool.kind in SENSITIVE:
                    if row:
                        raise ApprovalDenied("action already attempted")
                    self.approvals.consume(db, action, approval_id)
                if row:
                    if (
                        row["payload_hash"] != action.payload_hash
                        or row["state"] != "done"
                    ):
                        raise GatewayDenied("action outcome uncertain")
                    receipt = parse(row["receipt"])
                else:
                    db.execute(
                        "INSERT INTO actions(id,payload_hash,state) VALUES(?,?,'pending')",
                        (action.id, action.payload_hash),
                    )
                    receipt = None
            reason = "screening"
            self.checkpoint()
            if receipt is not None:
                self._screen_data(
                    tool.source,
                    receipt["result"],
                    required=tool.egress is not None or tool.source is not Source.TOOL,
                )
                self.audit.event("allow", "cached_receipt")
                return receipt
            if tool.secret_names and self.vault is None:
                raise SecretUnavailable("encrypted vault unavailable")
            secrets = self.vault.inject(tool.secret_names) if tool.secret_names else {}
            context = ToolContext(
                tool.destination,
                tool.egress,
                MappingProxyType(secrets),
                self.checkpoint,
            )
            reason = "execution"
            self.audit.event("allow", "tool_dispatch")
            with self.store.transaction() as db:
                self._check_stop(db)
                if tool.kind in SENSITIVE:
                    grant = db.execute(
                        "SELECT expires FROM gateway_approvals WHERE action_id=? AND used=1",
                        (action.id,),
                    ).fetchone()
                    if not grant or grant[0] <= self.clock():
                        raise ApprovalDenied("approval expired before dispatch")
            output = (
                tool.handler(args, action.id, context)
                if tool.contextual
                else tool.handler(args, action.id)
            )
            reason = "output_screening"
            if type(output) is not dict or compact_size(output) > 1500:
                raise ValueError("invalid or oversized tool evidence")
            output = self._screen_data(
                tool.source,
                output,
                required=tool.egress is not None or tool.source is not Source.TOOL,
            )
            self.checkpoint()
            receipt = {
                "action_id": action.id,
                "tool": name,
                "result": output,
                "result_hash": digest(output),
                "tier": tier.value,
            }
            with self.store.transaction() as db:
                self._check_stop(db)
                db.execute(
                    "UPDATE actions SET state='done',receipt=? WHERE id=? AND state='pending'",
                    (encode(receipt), action.id),
                )
            return receipt
        except Exception as err:
            # Audit failure also blocks execution. Never propagate arbitrary handler/scanner text.
            try:
                self.audit.event(
                    "deny",
                    "emergency_stop" if isinstance(err, EmergencyStopped) else reason,
                )
            except OSError:
                raise GatewayDenied("gateway audit unavailable") from None
            if isinstance(err, EmergencyStopped):
                raise EmergencyStopped("emergency stop") from None
            raise GatewayDenied("gateway denied: " + reason) from None
