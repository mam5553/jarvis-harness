"""Ops protocol, offline enforcement and disabled Zengram transport contract."""

from hashlib import sha256
import math
import re
from typing import Protocol
from uuid import uuid4, UUID

from hub.errors import IntegrationUnavailable
from hub.orchestrator.schemas import string, integer, compact_size
from hub.security.firewall import Firewall, Source
from hub.security.gateway import GatewayDenied
from .policy import OPS, PUBLIC

OPS_COLLECTIONS = frozenset({"tasks", "code", "crm", "scheduling"})
PUBLIC_COLLECTIONS = frozenset({"social", "clips", "outreach_drafts"})
PRIVATE_MARKERS = (
    "tier1_private",
    "body_enc",
    "medical_fixture",
    "medication_fixture",
    "bank_fixture",
    "tax_fixture",
    "sensitive_fixture",
)


def body_hash(body):
    return sha256(body.encode("utf-8")).hexdigest()


def validate_body(body):
    string(body)
    if "\x00" in body:
        raise ValueError("invalid body")
    return body


def collection(value, choices):
    if type(value) is not str or value not in choices:
        raise ValueError("invalid collection")
    return value


def key(value):
    if type(value) is not str or not re.fullmatch("[0-9a-f]{64}", value):
        raise ValueError("invalid key")
    return value


def record_id(value):
    if type(value) is not str or str(UUID(value)) != value:
        raise ValueError("invalid record id")
    return value


def embed(text):
    seed = sha256(text.encode("utf-8")).digest()
    values = [
        (b - 128) / 128
        for counter in range(12)
        for b in sha256(seed + counter.to_bytes(4, "big")).digest()
    ]
    norm = math.sqrt(sum(v * v for v in values))
    return tuple(v / norm for v in values)


def excerpts(rows, limit):
    result = []
    for row in rows[:limit]:
        item = {
            "id": row["id"],
            "collection": row["collection"],
            "excerpt": row["body"][:240],
        }
        # Enforce encoded gateway bound even for multibyte text.
        while compact_size({"records": result + [item]}) > 1500 and item["excerpt"]:
            item["excerpt"] = item["excerpt"][:-1]
        if not item["excerpt"] or compact_size({"records": result + [item]}) > 1500:
            break
        result.append(item)
    return {"records": result}


class OpsStore(Protocol):
    def upsert(self, actor, collection_name, body, idempotency_key): ...
    def search(self, actor, collection_name, query, limit): ...
    def revoke(self, actor, ident): ...
    def read_projection(self, actor, collection_name, limit): ...
    def check_public_submission(self, actor, body): ...
    def publish(self, actor, draft): ...
    def revoke_projection(self, actor, ident): ...


class FixtureOpsStore:
    def __init__(self, policy, firewall=None):
        self.policy = policy
        self._firewall = firewall or Firewall()
        self._records = {}
        self._keys = {}
        self._projection = {}
        self._revocations = []

    def upsert(self, actor, collection_name, body, idempotency_key):
        with self.policy.lock:
            self.policy.require(actor, OPS, "write")
            collection(collection_name, OPS_COLLECTIONS)
            validate_body(body)
            if any(marker in body.casefold() for marker in PRIVATE_MARKERS):
                raise GatewayDenied("denied")
            key(idempotency_key)
            self._firewall.screen(Source.AGENT, body)
            hashed = body_hash(body)
            prior = self._keys.get((actor, idempotency_key))
            if prior:
                row = self._records[prior]
                if row["body_sha256"] != hashed or row["collection"] != collection_name:
                    raise GatewayDenied("denied")
                return {"id": prior, "body_sha256": hashed}
            ident = str(uuid4())
            self._records[ident] = {
                "id": ident,
                "collection": collection_name,
                "body": body,
                "body_sha256": hashed,
                "embedding": embed(body),
                "actor": actor,
                "revoked": False,
            }
            self._keys[actor, idempotency_key] = ident
            return {"id": ident, "body_sha256": hashed}

    def search(self, actor, collection_name, query, limit):
        with self.policy.lock:
            self.policy.require(actor, OPS, "read")
            collection(collection_name, OPS_COLLECTIONS)
            string(query, 500)
            integer(limit, 1, 5)
            self._firewall.screen(Source.AGENT, query)
            vector = embed(query)
            rows = [
                r
                for r in self._records.values()
                if not r["revoked"] and r["collection"] == collection_name
            ]
            rows.sort(
                key=lambda r: (
                    -sum(a * b for a, b in zip(vector, r["embedding"])),
                    r["id"],
                )
            )
            return excerpts(rows, limit)

    def revoke(self, actor, ident):
        with self.policy.lock:
            self.policy.require(actor, OPS, "revoke_own")
            row = self._records.get(record_id(ident))
            if row is None:
                raise GatewayDenied("denied")
            if row["actor"] != actor:
                self.policy.require(actor, OPS, "revoke_any")
            if not row["revoked"]:
                row["revoked"] = True
                self._revocations.append((actor, OPS, ident))
            return {"id": ident, "revoked": True}

    def read_projection(self, actor, collection_name, limit):
        with self.policy.lock:
            self.policy.require(actor, PUBLIC, "read")
            collection(collection_name, PUBLIC_COLLECTIONS)
            integer(limit, 1, 5)
            rows = [
                r
                for r in self._projection.values()
                if not r["revoked"] and r["collection"] == collection_name
            ]
            return excerpts(rows, limit)

    def check_public_submission(self, actor, body):
        # Only Jarvis is allowed to submit a host-originated public draft.
        # The public worker must never be able to probe operational contents.
        with self.policy.lock:
            self.policy.require(actor, PUBLIC, "submit")
            self.policy.require(actor, OPS, "read")
            validate_body(body)
            if any(
                row["body"] in body or ident in body
                for ident, row in self._records.items()
            ):
                raise GatewayDenied("denied")

    def publish(self, actor, draft):
        from .tier3_sandbox import PublicDraft, public_body

        with self.policy.lock:
            self.policy.require(actor, PUBLIC, "publish")
            if type(draft) is not PublicDraft or draft.revoked or draft.actor != actor:
                raise GatewayDenied("denied")
            record_id(draft.id)
            public_body(draft.body, draft.source_tier)
            if actor == "jarvis":
                self.check_public_submission(actor, draft.body)
            collection(draft.collection, PUBLIC_COLLECTIONS)
            self._firewall.screen(Source.AGENT, draft.body)
            hashed = body_hash(draft.body)
            prior = self._projection.get(draft.id)
            if prior:
                if prior["body_sha256"] != hashed or prior["revoked"]:
                    raise GatewayDenied("denied")
            else:
                self._projection[draft.id] = {
                    "id": draft.id,
                    "collection": draft.collection,
                    "body": draft.body,
                    "body_sha256": hashed,
                    "source_tier": PUBLIC,
                    "actor": actor,
                    "revoked": False,
                }
            return {"id": draft.id, "body_sha256": hashed}

    def revoke_projection(self, actor, ident):
        with self.policy.lock:
            self.policy.require(actor, PUBLIC, "revoke_any")
            row = self._projection.get(record_id(ident))
            if row is None:
                raise GatewayDenied("denied")
            if not row["revoked"]:
                row["revoked"] = True
                self._revocations.append((actor, PUBLIC, ident))
            return {"id": ident, "revoked": True}


class ZengramOpsStore:
    """TODO: reviewed host-authenticated transport and transaction binding."""

    @classmethod
    def connect(cls, dsn):
        # Configuration alone grants no permission. No driver or connection is
        # opened in Stage 2A, even when the host environment requests enablement.
        raise IntegrationUnavailable("Zengram transport unavailable")

    def _unavailable(self, *args, **kwargs):
        raise IntegrationUnavailable("Zengram transport unavailable")

    upsert = search = revoke = read_projection = publish = revoke_projection = (
        _unavailable
    )
    check_public_submission = _unavailable
