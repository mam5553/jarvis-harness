"""Local deliverable tracking and one-use handoff intent."""

from uuid import uuid4

from hub.security.approvals import Action, ApprovalDenied
from hub.orchestrator.schemas import digest, encode
from .ledger import hash_value
from .schema import ensure


class Delivery:
    def __init__(self, gateway):
        self.gateway = gateway
        self.store = gateway.store
        ensure(self.store)

    def create(self, authority, client_id, kind, artifact_sha256, status="ready"):
        self.gateway.approvals.require_owner(authority)
        hash_value(artifact_sha256)
        if kind not in (
            "white_label",
            "audit",
            "media",
            "mentorship_notes",
        ) or status not in ("draft", "ready"):
            raise ValueError("invalid deliverable")
        ident = uuid4().hex
        with self.store.transaction() as db:
            self.gateway._check_stop(db)
            if not db.execute(
                "SELECT 1 FROM clients WHERE id=?", (client_id,)
            ).fetchone():
                raise ApprovalDenied("client unavailable")
            db.execute(
                "INSERT INTO deliverables VALUES(?,?,?,?,?,'tier2_ops')",
                (ident, client_id, kind, status, artifact_sha256),
            )
        return ident

    def _action(self, db, ident):
        self.gateway._check_stop(db)
        row = db.execute(
            """SELECT d.*, c.id AS destination_id FROM deliverables d
            JOIN clients c ON c.id=d.client_id WHERE d.id=? AND d.status='ready'""",
            (ident,),
        ).fetchone()
        if row is None:
            raise ApprovalDenied("deliverable unavailable")
        return Action(
            ident,
            "jarvis",
            "tier2_ops",
            "revenue.deliver",
            "send",
            "client:" + row["destination_id"],
            digest(
                {"deliverable_id": ident, "artifact_sha256": row["artifact_sha256"]}
            ),
        )

    def prepare(self, authority, deliverable_id):
        self.gateway.approvals.require_owner(authority)
        with self.store.transaction() as db:
            return self._action(db, deliverable_id)

    def handoff(self, authority, deliverable_id, approval_id):
        self.gateway.approvals.require_owner(authority)
        if type(approval_id) is not str or not approval_id:
            raise ApprovalDenied("send approval required")
        with self.store.transaction() as db:
            action = self._action(db, deliverable_id)
            self.gateway.approvals.consume(db, action, approval_id)
            db.execute(
                "UPDATE deliverables SET status='approved_unsent' WHERE id=?",
                (deliverable_id,),
            )
            receipt = {"state": "approved_unsent"}
            db.execute(
                "INSERT INTO actions VALUES(?,?,'done',?)",
                (action.id, action.payload_hash, encode(receipt)),
            )
        return receipt

    def public_media(self, authority, deliverable_id):
        """Only the artifact digest may be copied into a public caption."""
        self.gateway.approvals.require_owner(authority)
        with self.store.transaction() as db:
            self.gateway._check_stop(db)
            row = db.execute(
                "SELECT artifact_sha256 FROM deliverables WHERE id=?", (deliverable_id,)
            ).fetchone()
            if row is None:
                raise ApprovalDenied("deliverable unavailable")
            return {"artifact_sha256": row["artifact_sha256"]}
