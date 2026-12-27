"""Explicit, offline-injectable public overflow with persisted quota guards."""

from dataclasses import dataclass
import re
import time
import unicodedata
from uuid import uuid4

from hub.contracts import Tier
from hub.errors import IntegrationUnavailable
from hub.orchestrator.schemas import compact_size, encode, parse
from hub.security.firewall import Firewall, ScreeningDenied, Source

FREE_PROVIDERS = ("google_ai_studio", "groq", "openrouter")
_ENDPOINTS = {
    "google_ai_studio": "https://generativelanguage.googleapis.com",
    "groq": "https://api.groq.com",
    "openrouter": "https://openrouter.ai",
    "local_ollama": "http://127.0.0.1:11434",
}
_SENSITIVE = re.compile(
    r"tier[12]_|body_enc|vault:|\b(?:private|confidential|credentials?|password|"
    r"secrets?|api[ _-]?key|access[ _-]?token|refresh[ _-]?token|bearer|authorization|"
    r"financial|bank(?:ing)?|account[ _-]?(?:number|balance)|routing[ _-]?number|"
    r"credit[ _-]?card|tax|medical|medication|ssn|client|customer|legal[ _-]?name|"
    r"contact[ _-]?(?:email|phone)|sensitive|invoice|payment|payroll)\b"
    r"|[\w.+%-]+@[\w.-]+\.[a-z]{2,}|(?:sk-|ghp_|AKIA|AIza|gsk_|xox[baprs]-)[\w-]{18,}"
    r"|-----BEGIN [^-]*PRIVATE KEY-----|\b\d{3}-\d{2}-\d{4}\b"
    r"|\b(?:\d[ -]?){13,19}\b|\b\d{3}[-. ]\d{3}[-. ]\d{4}\b"
    r"|\beyJ[\w-]+\.[\w-]+\.[\w-]+\b",
    re.IGNORECASE,
)


class OverflowPolicyDenied(RuntimeError):
    pass


class OverflowDeferred(IntegrationUnavailable):
    pass


@dataclass(frozen=True)
class OverflowLimit:
    rpm: int
    tpm: int
    rpd: int
    tpd: int

    def __post_init__(self):
        if any(
            type(n) is not int or n <= 0
            for n in (self.rpm, self.tpm, self.rpd, self.tpd)
        ):
            raise ValueError("known positive quota caps required")


@dataclass(frozen=True)
class OverflowAdapter:
    provider: str
    model: str
    endpoint: str
    call: object

    def __post_init__(self):
        if any(
            type(v) is not str or not v.strip() or "deepseek" in v.casefold()
            for v in (self.provider, self.model, self.endpoint)
        ):
            raise OverflowPolicyDenied("invalid or denied provider metadata")
        if (
            self.provider not in _ENDPOINTS
            or self.endpoint != _ENDPOINTS[self.provider]
            or (self.provider == "openrouter" and not self.model.endswith(":free"))
            or not callable(self.call)
        ):
            raise OverflowPolicyDenied("provider or model unavailable")


class FreeOverflow:
    """Only trusted host-injected adapters are accepted; no network client exists."""

    def __init__(
        self,
        store,
        adapters,
        limits,
        authorized=(),
        *,
        clock=time.time,
        failure_threshold=2,
        cooldown_seconds=300,
    ):
        if (
            type(failure_threshold) is not int
            or failure_threshold < 1
            or type(cooldown_seconds) is not int
            or cooldown_seconds < 1
        ):
            raise ValueError("invalid breaker configuration")
        self.store = store
        self.adapters = dict(adapters)
        self.limits = dict(limits)
        self.authorized = frozenset(authorized)
        self.clock = clock
        self.failure_threshold = failure_threshold
        self.cooldown_seconds = cooldown_seconds
        if any(
            p not in _ENDPOINTS
            for p in self.adapters.keys() | self.limits.keys() | self.authorized
        ):
            raise OverflowPolicyDenied("provider denied")
        for provider, adapter in self.adapters.items():
            if type(adapter) is not OverflowAdapter or adapter.provider != provider:
                raise OverflowPolicyDenied("adapter metadata mismatch")
        if any(type(limit) is not OverflowLimit for limit in self.limits.values()):
            raise ValueError("known quota caps required")
        with store.transaction() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS free_overflow_limits (
                provider TEXT PRIMARY KEY, rpm INTEGER NOT NULL CHECK(rpm>0),
                tpm INTEGER NOT NULL CHECK(tpm>0), rpd INTEGER NOT NULL CHECK(rpd>0),
                tpd INTEGER NOT NULL CHECK(tpd>0))""")
            for provider, limit in self.limits.items():
                db.execute(
                    """INSERT INTO free_overflow_limits VALUES(?,?,?,?,?)
                    ON CONFLICT(provider) DO UPDATE SET rpm=excluded.rpm,
                    tpm=excluded.tpm,rpd=excluded.rpd,tpd=excluded.tpd""",
                    (provider, limit.rpm, limit.tpm, limit.rpd, limit.tpd),
                )
            db.execute("""CREATE TABLE IF NOT EXISTS free_overflow_usage (
                id TEXT PRIMARY KEY, provider TEXT NOT NULL, stamp REAL NOT NULL,
                tokens INTEGER NOT NULL CHECK(tokens>=0))""")
            db.execute(
                "CREATE INDEX IF NOT EXISTS free_overflow_window ON free_overflow_usage(provider,stamp)"
            )
            db.execute("""CREATE TABLE IF NOT EXISTS free_overflow_breaker (
                provider TEXT PRIMARY KEY, failures INTEGER NOT NULL, until REAL NOT NULL)""")

    def _reserve(self, provider, tokens):
        now = self.clock()
        with self.store.transaction() as db:
            caps = db.execute(
                "SELECT rpm,tpm,rpd,tpd FROM free_overflow_limits WHERE provider=?",
                (provider,),
            ).fetchone()
            if caps is None:
                return None
            limit = OverflowLimit(*caps)
            state = db.execute(
                "SELECT until FROM free_overflow_breaker WHERE provider=?", (provider,)
            ).fetchone()
            if state and state[0] > now:
                return None
            for start, requests, cap in (
                (now - 60, limit.rpm, limit.tpm),
                (now - now % 86400, limit.rpd, limit.tpd),
            ):
                count, used = db.execute(
                    """SELECT count(*),coalesce(sum(tokens),0)
                    FROM free_overflow_usage WHERE provider=? AND stamp>=?""",
                    (provider, start),
                ).fetchone()
                if count >= requests or used + tokens > cap:
                    return None
            ident = uuid4().hex
            db.execute(
                "INSERT INTO free_overflow_usage VALUES(?,?,?,?)",
                (ident, provider, now, tokens),
            )
            return ident

    def _failure(self, provider, delay=0):
        with self.store.transaction() as db:
            state = db.execute(
                "SELECT failures,until FROM free_overflow_breaker WHERE provider=?",
                (provider,),
            ).fetchone()
            failures, until = tuple(state) if state else (0, 0)
            failures += 1
            if delay or failures >= self.failure_threshold:
                until = max(until, self.clock() + max(delay, self.cooldown_seconds))
            db.execute(
                """INSERT INTO free_overflow_breaker VALUES(?,?,?)
                ON CONFLICT(provider) DO UPDATE SET failures=excluded.failures,until=excluded.until""",
                (provider, failures, until),
            )

    def call(self, payload, tier, *, max_tokens=1500, provider=None):
        from . import QuotaError, Response, retry_delay

        if tier is not Tier.PUBLIC:
            raise OverflowPolicyDenied("public tier required")
        if provider is not None and provider not in FREE_PROVIDERS:
            raise OverflowPolicyDenied("provider denied")
        if type(max_tokens) is not int or not 1 <= max_tokens <= 1500:
            raise ValueError("invalid output reservation")
        try:
            # Round trip isolates the adapter input from caller mutation.
            text = encode(payload)
            payload = parse(text)
            normalized = unicodedata.normalize("NFKC", text)
            normalized = re.sub(r"\\[nrt]", " ", normalized)
            normalized = "".join(
                c for c in normalized if unicodedata.category(c) != "Cf"
            )
            if _SENSITIVE.search(
                normalized.replace("_", " ").replace("-", " ")
            ) or _SENSITIVE.search(normalized):
                raise OverflowPolicyDenied("sensitive payload denied")
            Firewall().screen(Source.AGENT, payload)
        except (ValueError, TypeError, ScreeningDenied):
            raise OverflowPolicyDenied("payload screening failed") from None
        tokens = compact_size(payload) + max_tokens + 128
        chain = ((provider,) if provider else FREE_PROVIDERS) + ("local_ollama",)
        for name in chain:
            if (
                name not in self.authorized
                or name not in self.adapters
                or name not in self.limits
            ):
                continue
            reservation = self._reserve(name, tokens)
            if reservation is None:
                continue
            try:
                raw, actual = self.adapters[name].call(parse(text), max_tokens)
                if type(actual) is not int or not 0 <= actual <= 2**63 - 1:
                    raise ValueError("invalid usage")
                with self.store.transaction() as db:
                    db.execute(
                        "UPDATE free_overflow_usage SET tokens=? WHERE id=?",
                        (actual, reservation),
                    )
                if actual > tokens:
                    self._failure(name, self.cooldown_seconds)
                    continue
                value = parse(raw)
                if type(value) is not dict or compact_size(value) > max_tokens:
                    raise ValueError("invalid response")
            except QuotaError as exc:
                self._failure(name, retry_delay(exc.retry_after, self.clock()))
                continue
            except Exception:
                self._failure(name)
                continue
            with self.store.transaction() as db:
                # An in-flight success must not clear an active cooldown.
                db.execute(
                    "UPDATE free_overflow_breaker SET failures=0 WHERE provider=? AND until<=?",
                    (name, self.clock()),
                )
            return Response(name, value, False, actual)
        raise OverflowDeferred("no authorized overflow capacity")
