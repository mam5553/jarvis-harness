"""Review-only email drafting and single-use approval receipts."""

from hashlib import sha256
from uuid import uuid4

from hub.security.approvals import Action, ApprovalDenied
from hub.security.firewall import Source
from hub.security.gateway import (
    IntegrationUnavailable,
    digest,
    encode,
    object_fields,
    string,
)

from .leads import normalize_email, suppressed
from .schema import ensure
from .templates import plain, render


def header(value, limit=120):
    value = plain(string(value, limit))
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise ValueError("invalid header")
    return value


def action_for(draft):
    object_fields(draft, ("id", "recipient", "subject", "body", "status"))
    payload = {
        "draft_id": draft["id"],
        "recipient": normalize_email(draft["recipient"]),
        "subject": header(draft["subject"]),
        "body_sha256": sha256(draft["body"].encode("utf8")).hexdigest(),
    }
    return Action(
        draft["id"],
        "jarvis",
        "tier2_ops",
        "revenue.email",
        "send",
        "email:b2b",
        digest(payload),
    )


class Outreach:
    def __init__(self, gateway):
        self.gateway = gateway
        self.store = gateway.store
        ensure(self.store)

    def create(self, authority, draft):
        self.gateway.approvals.require_owner(authority)
        self.gateway.checkpoint()
        # Screen the untrusted email before processing or validating its fields.
        self.gateway.screen(
            Source.EMAIL, draft.get("body") if isinstance(draft, dict) else draft
        )
        object_fields(
            draft,
            (
                "lead_id",
                "channel",
                "template_id",
                "city",
                "subject",
                "body",
                "from_name",
                "postal_json",
            ),
        )
        self.gateway.ensure_secret_free(draft)
        if draft["channel"] != "email_b2b":
            raise ValueError("email_b2b required")
        subject = header(draft["subject"])
        sender = header(draft["from_name"])
        city = header(draft["city"], 80)
        postal = object_fields(
            draft["postal_json"], ("street", "city", "region", "postal_code", "country")
        )
        address = ", ".join(
            header(postal[key], 120)
            for key in ("street", "city", "region", "postal_code", "country")
        )
        body = plain(string(draft["body"], 4000), unsubscribe=True)
        if "{unsubscribe}" not in body:
            raise ValueError("unsubscribe required")
        with self.store.transaction() as db:
            self.gateway._check_stop(db)
            lead = db.execute(
                "SELECT business_name, contact_email, relationship, status FROM leads WHERE id=?",
                (draft["lead_id"],),
            ).fetchone()
            if not lead or lead["relationship"] != "warm":
                raise ApprovalDenied("warm lead required")
            recipient = normalize_email(lead["contact_email"])
            if body != render(draft["template_id"], lead["business_name"], city):
                raise ValueError("body must match frozen template")
            body = string(f"{body}\n\nFrom: {sender}\nPostal address: {address}", 4000)
            self.gateway.screen(Source.EMAIL, body)
            status = "pending_approval"
            if lead["status"] != "new" or suppressed(db, recipient):
                status = "suppressed"
            result = {
                "id": uuid4().hex,
                "recipient": recipient,
                "subject": subject,
                "body": body,
                "status": status,
            }
            action = action_for(result)
            db.execute(
                "INSERT INTO outreach_drafts VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (
                    result["id"],
                    draft["lead_id"],
                    draft["channel"],
                    draft["template_id"],
                    subject,
                    body,
                    encode(postal),
                    uuid4().hex,
                    status,
                    action.payload_hash,
                    self.gateway.clock(),
                ),
            )
            self.gateway.audit.event("allow", "revenue_draft_created")
        return result

    def _check_draft(self, db, draft, action):
        row = db.execute(
            """SELECT d.status, d.payload_hash, l.contact_email, l.status AS lead_status,
                      l.relationship FROM outreach_drafts d JOIN leads l ON l.id=d.lead_id
                      WHERE d.id=?""",
            (action.id,),
        ).fetchone()
        if (
            not row
            or row["status"] != "pending_approval"
            or row["lead_status"] != "new"
            or row["relationship"] != "warm"
            or suppressed(db, row["contact_email"])
            or row["payload_hash"] != action.payload_hash
            or row["contact_email"] != draft["recipient"]
            or draft["status"] != "pending_approval"
        ):
            raise ApprovalDenied("draft unavailable, changed or suppressed")

    def prepare(self, authority, draft):
        self.gateway.approvals.require_owner(authority)
        self.gateway.checkpoint()
        action = action_for(draft)
        with self.store.transaction() as db:
            self.gateway._check_stop(db)
            self._check_draft(db, draft, action)
        return action

    def submit(self, authority, draft, approval_id):
        self.gateway.approvals.require_owner(authority)
        self.gateway.checkpoint()
        if type(approval_id) is not str or not approval_id:
            raise ApprovalDenied("send approval required")
        action = action_for(draft)
        receipt = {"state": "approved_unsent"}
        with self.store.transaction() as db:
            self.gateway._check_stop(db)
            self.gateway.approvals.consume(db, action, approval_id)
            self._check_draft(db, draft, action)
            db.execute(
                "UPDATE outreach_drafts SET status='approved_unsent' WHERE id=?",
                (action.id,),
            )
            db.execute(
                "INSERT INTO actions VALUES(?,?,'done',?)",
                (action.id, action.payload_hash, encode(receipt)),
            )
            self.gateway.audit.event("allow", "revenue_email_approved_unsent")
        return receipt

    def transmit(self, *args, **kwargs):
        # TODO: separately review and authorize an SMTP transport.
        raise IntegrationUnavailable("smtp disabled")
