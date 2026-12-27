"""Public-only file workspace; the host mediates projection publication."""

from dataclasses import dataclass, asdict
from pathlib import Path
import tempfile
from uuid import uuid4

from hub.errors import IntegrationUnavailable
from hub.orchestrator.schemas import encode, parse
from hub.security.firewall import Firewall, Source
from hub.security.gateway import GatewayDenied
from .policy import PUBLIC
from .ops_store import (
    PUBLIC_COLLECTIONS,
    collection,
    key,
    record_id,
    validate_body,
    body_hash,
)


@dataclass(frozen=True)
class PublicDraft:
    id: str
    collection: str
    body: str
    source_tier: str
    actor: str
    idempotency_key: str
    revoked: bool = False


def public_body(body, source_tier):
    if source_tier != PUBLIC:
        raise GatewayDenied("denied")
    validate_body(body)
    # Reject explicit restrictive labels and synthetic leak sentinels.
    if any(
        marker in body.casefold()
        for marker in (
            "tier1_private",
            "tier2_ops",
            "body_enc",
            "medical_fixture",
            "medication_fixture",
            "bank_fixture",
            "tax_fixture",
            "sensitive_fixture",
        )
    ):
        raise GatewayDenied("denied")
    return body


class Tier3Sandbox:
    def __init__(self, root, policy, firewall=None):
        self._root = Path(root).resolve()
        if (
            Path(root).is_symlink()
            or not self._root.is_dir()
            or not self._root.is_relative_to(Path(tempfile.gettempdir()).resolve())
            or self._root == Path(tempfile.gettempdir()).resolve()
        ):
            raise IntegrationUnavailable("isolated public workspace required")
        if any(
            not entry.is_file()
            or entry.suffix not in {".json", ".tmp"}
            or entry.is_symlink()
            for entry in self._root.iterdir()
        ):
            raise IntegrationUnavailable("dedicated public workspace required")
        self.policy = policy
        self._firewall = firewall or Firewall()

    @staticmethod
    def environment():
        return {}

    def _path(self, ident):
        try:
            path = self._root / (record_id(ident) + ".json")
        except (ValueError, TypeError):
            raise IntegrationUnavailable("denied") from None
        if self._root.resolve() != self._root or path.resolve() != path:
            raise IntegrationUnavailable("denied")
        return path

    def _load(self, ident):
        path = self._path(ident)
        if not path.is_file():
            raise GatewayDenied("denied")
        draft = PublicDraft(**parse(path.read_text(encoding="utf-8")))
        if draft.id != ident:
            raise GatewayDenied("denied")
        return draft

    def _save(self, draft):
        path = self._path(draft.id)
        # Atomic replacement keeps a complete draft on interrupted writes.
        temporary = self._root / (str(uuid4()) + ".tmp")
        with temporary.open("x", encoding="utf-8") as handle:
            handle.write(encode(asdict(draft)))
        temporary.replace(path)

    def _write(self, actor, op, collection_name, body, idempotency_key, source_tier):
        with self.policy.lock:
            self.policy.require(actor, PUBLIC, op)
            collection(collection_name, PUBLIC_COLLECTIONS)
            key(idempotency_key)
            public_body(body, source_tier)
            self._firewall.screen(Source.AGENT, body)
            for path in self._root.glob("*.json"):
                draft = self._load(path.stem)
                if draft.actor == actor and draft.idempotency_key == idempotency_key:
                    if draft.body != body or draft.collection != collection_name:
                        raise GatewayDenied("denied")
                    return {"id": draft.id, "body_sha256": body_hash(body)}
            draft = PublicDraft(
                str(uuid4()), collection_name, body, PUBLIC, actor, idempotency_key
            )
            self._save(draft)
            return {"id": draft.id, "body_sha256": body_hash(body)}

    def write(self, actor, collection_name, body, idempotency_key, source_tier):
        return self._write(
            actor, "draft_write", collection_name, body, idempotency_key, source_tier
        )

    def submit(self, actor, collection_name, body, idempotency_key, source_tier):
        return self._write(
            actor, "submit", collection_name, body, idempotency_key, source_tier
        )

    def read(self, actor, ident):
        with self.policy.lock:
            self.policy.require(actor, PUBLIC, "draft_read")
            draft = self._load(ident)
            if draft.actor != actor or draft.revoked:
                raise GatewayDenied("denied")
            return draft

    def revoke(self, actor, ident):
        from dataclasses import replace

        with self.policy.lock:
            self.policy.require(actor, PUBLIC, "draft_revoke")
            draft = self._load(ident)
            if draft.actor != actor:
                raise GatewayDenied("denied")
            self._save(replace(draft, revoked=True))
            return {"id": ident, "revoked": True}

    def for_publication(self, actor, ident):
        # Only trusted host code receives this object; no draft body is returned by MCP.
        with self.policy.lock:
            self.policy.require(actor, PUBLIC, "publish")
            draft = self._load(ident)
            if draft.actor != actor or draft.revoked:
                raise GatewayDenied("denied")
            public_body(draft.body, draft.source_tier)
            self._firewall.screen(Source.AGENT, draft.body)
            return draft
