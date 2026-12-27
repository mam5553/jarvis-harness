"""Owner-local CRM records and normalized suppression."""

import re
from uuid import uuid4

from hub.security.gateway import digest, object_fields, string
from hub.security.approvals import ApprovalDenied

from .schema import ensure


def normalize_email(email):
    if (
        type(email) is not str
        or len(email) > 254
        or not re.fullmatch(
            r"[a-zA-Z0-9_+%-]+(?:\.[a-zA-Z0-9_+%-]+)*@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+",
            email,
        )
    ):
        raise ValueError("invalid single email address")
    return email.lower()


def suppressed(db, email):
    return (
        db.execute("SELECT 1 FROM suppression WHERE email=?", (email,)).fetchone()
        is not None
    )


class LeadBook:
    def __init__(self, gateway):
        self.gateway = gateway
        self.store = gateway.store
        ensure(self.store)

    def _authorize(self, authority):
        self.gateway.approvals.require_owner(authority)
        self.gateway.checkpoint()

    def insert(self, authority, lead):
        self._authorize(authority)
        object_fields(
            lead, ("source", "business_name", "contact_email", "contact_phone")
        )
        source = lead["source"]
        if source not in ("manual", "playwright_audit", "outscraper_fixture"):
            raise ValueError("invalid lead source")
        name = string(lead["business_name"], 120)
        email = lead["contact_email"]
        if email is not None:
            email = normalize_email(email)
        phone = lead["contact_phone"]
        if phone is not None:
            string(phone, 80)
        self.gateway.ensure_secret_free(lead)
        ident = uuid4().hex
        relationship = "unknown" if source == "manual" else "unknown_scraped"
        with self.store.transaction() as db:
            self.gateway._check_stop(db)
            status = "suppressed" if suppressed(db, email) else "new"
            db.execute(
                "INSERT INTO leads VALUES(?,?,?,?,?,?,?,?,?,?)",
                (
                    ident,
                    source,
                    name,
                    email,
                    phone,
                    relationship,
                    status,
                    "tier2_ops",
                    digest(lead),
                    self.gateway.clock(),
                ),
            )
            self.gateway.audit.event("allow", "revenue_lead_inserted")
        return ident

    def read(self, authority, lead_id):
        self._authorize(authority)
        with self.store.transaction() as db:
            self.gateway._check_stop(db)
            row = db.execute("SELECT * FROM leads WHERE id=?", (lead_id,)).fetchone()
            if row is None:
                raise ApprovalDenied("lead unavailable")
            return dict(row)

    def mark_warm(self, authority, lead_id):
        self._authorize(authority)
        with self.store.transaction() as db:
            self.gateway._check_stop(db)
            if (
                db.execute(
                    "UPDATE leads SET relationship='warm' WHERE id=?", (lead_id,)
                ).rowcount
                != 1
            ):
                raise ApprovalDenied("lead unavailable")
            self.gateway.audit.event("allow", "revenue_lead_marked_warm")

    def suppress(self, authority, email, reason_code):
        self._authorize(authority)
        email = normalize_email(email)
        if reason_code not in ("unsubscribe", "owner", "bounce"):
            raise ValueError("invalid suppression reason")
        with self.store.transaction() as db:
            self.gateway._check_stop(db)
            db.execute(
                "INSERT INTO suppression VALUES(?,?,?) ON CONFLICT(email) DO UPDATE SET reason_code=excluded.reason_code, at=excluded.at",
                (email, reason_code, self.gateway.clock()),
            )
            db.execute(
                "UPDATE leads SET status='suppressed' WHERE contact_email=?", (email,)
            )
            db.execute(
                """UPDATE outreach_drafts SET status='suppressed'
                   WHERE lead_id IN (SELECT id FROM leads WHERE contact_email=?)
                   AND status IN ('draft','pending_approval','approved_unsent')""",
                (email,),
            )
            self.gateway.audit.event("allow", "revenue_email_suppressed")
