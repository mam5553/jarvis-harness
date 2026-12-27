"""Local, owner-approved glasses ingest in the isolated SQLite jail."""

from hashlib import sha256

from hub.security.approvals import Action, ApprovalDenied
from hub.orchestrator.schemas import digest, encode, integer, object_fields, string
from .ledger import hash_value


def validate_manifest(manifest):
    object_fields(manifest, ("device", "scene", "sha256", "duration_s"))
    if manifest["device"] != "smart_glasses" or manifest["scene"] not in (
        "field_pov",
        "mentorship",
    ):
        raise ValueError("invalid glasses manifest")
    hash_value(manifest["sha256"])
    integer(manifest["duration_s"], 1, 14400)
    return manifest


class Glasses:
    def __init__(self, gateway):
        self.gateway = gateway
        self.store = gateway.store
        with self.store.transaction() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS glasses_ingest (
                id TEXT PRIMARY KEY, manifest TEXT NOT NULL, body BLOB NOT NULL,
                ops_note TEXT, tier TEXT NOT NULL CHECK(tier='tier2_ops'))""")

    def prepare(
        self, authority, manifest, *, destination="glasses:local", mentorship_text=None
    ):
        self.gateway.approvals.require_owner(authority)
        self.gateway.checkpoint()
        validate_manifest(manifest)
        if destination != "glasses:local":
            raise ApprovalDenied("local ingest required")
        if mentorship_text is not None:
            if manifest["scene"] != "mentorship":
                raise ValueError("mentorship scene required")
            string(mentorship_text)
            self.gateway.ensure_secret_free(mentorship_text)
        payload = digest({"manifest": manifest, "note_sha256": digest(mentorship_text)})
        return Action(
            payload[:32],
            "jarvis",
            "tier2_ops",
            "revenue.glasses.ingest",
            "sensitive_device",
            destination,
            payload,
        )

    def ingest(
        self,
        authority,
        manifest,
        approval_id,
        *,
        body,
        mentorship_text=None,
        destination="glasses:local",
    ):
        action = self.prepare(
            authority,
            manifest,
            destination=destination,
            mentorship_text=mentorship_text,
        )
        if type(approval_id) is not str or not approval_id:
            raise ApprovalDenied("device approval required")
        if type(body) is not bytes or sha256(body).hexdigest() != manifest["sha256"]:
            raise ValueError("artifact digest mismatch")
        with self.store.transaction() as db:
            self.gateway._check_stop(db)
            self.gateway.approvals.consume(db, action, approval_id)
            db.execute(
                "INSERT INTO glasses_ingest VALUES(?,?,?,?,'tier2_ops')",
                (action.id, encode(manifest), body, mentorship_text),
            )
            receipt = {"artifact_sha256": manifest["sha256"], "tier": "tier2_ops"}
            db.execute(
                "INSERT INTO actions VALUES(?,?,'done',?)",
                (action.id, action.payload_hash, encode(receipt)),
            )
        return receipt
