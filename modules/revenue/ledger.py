"""Owner-local revenue ledger with unexecuted allocations."""

import re
from uuid import uuid4

from hub.security.approvals import ApprovalDenied
from hub.orchestrator.schemas import integer, string
from .schema import ensure


class DuplicateCharge(ValueError):
    pass


def hash_value(value):
    if type(value) is not str or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError("invalid SHA-256")
    return value


def _totals(db):
    totals = dict(
        db.execute(
            "SELECT kind, sum(amount_cents) FROM revenue_ledger GROUP BY kind"
        ).fetchall()
    )
    collected = totals.get("collected", 0)
    refunds = totals.get("refund", 0)
    return {
        "collected": collected,
        "refunds": refunds,
        "net": collected - refunds,
        "proposals": totals.get("proposal", 0),
    }


class Ledger:
    def __init__(self, gateway):
        self.gateway = gateway
        self.store = gateway.store
        ensure(self.store)

    def register_client(self, authority, legal_name, status="prospect"):
        self.gateway.approvals.require_owner(authority)
        string(legal_name, 120)
        self.gateway.ensure_secret_free(legal_name)
        if status not in ("prospect", "active", "closed"):
            raise ValueError("invalid client status")
        ident = uuid4().hex
        with self.store.transaction() as db:
            self.gateway._check_stop(db)
            db.execute(
                "INSERT INTO clients VALUES(?,?,?,?)",
                (ident, legal_name, status, self.gateway.clock()),
            )
        return ident

    def record(self, authority, client_id, kind, amount_cents, external_ref):
        self.gateway.approvals.require_owner(authority)
        if kind not in ("collected", "refund"):
            raise ValueError("invalid payment kind")
        integer(amount_cents, 1, 2**63 - 1)
        hash_value(external_ref)
        with self.store.transaction() as db:
            self.gateway._check_stop(db)
            prior = db.execute(
                "SELECT * FROM revenue_ledger WHERE external_ref=?", (external_ref,)
            ).fetchone()
            if prior:
                if (prior["client_id"], prior["kind"], prior["amount_cents"]) != (
                    client_id,
                    kind,
                    amount_cents,
                ):
                    raise DuplicateCharge("conflicting external reference")
                return dict(prior)
            if not db.execute(
                "SELECT 1 FROM clients WHERE id=?", (client_id,)
            ).fetchone():
                raise ApprovalDenied("client unavailable")
            ident = uuid4().hex
            db.execute(
                """INSERT INTO revenue_ledger
                (id,client_id,kind,amount_cents,currency,external_ref,created)
                VALUES(?,?,?,?,'USD',?,?)""",
                (
                    ident,
                    client_id,
                    kind,
                    amount_cents,
                    external_ref,
                    self.gateway.clock(),
                ),
            )
            return dict(
                db.execute(
                    "SELECT * FROM revenue_ledger WHERE id=?", (ident,)
                ).fetchone()
            )

    def propose(self, authority, debt_bps):
        self.gateway.approvals.require_owner(authority)
        integer(debt_bps, 8000, 8500)
        with self.store.transaction() as db:
            self.gateway._check_stop(db)
            net = _totals(db)["net"]
            if net < 100000:
                raise ApprovalDenied("collected threshold not met")
            debt = net * debt_bps // 10000
            ident = uuid4().hex
            db.execute(
                """INSERT INTO revenue_ledger
                (id,kind,amount_cents,currency,debt_bps,upgrade_bps,debt_cents,upgrade_cents,created)
                VALUES(?,'proposal',?,'USD',?,?,?,?,?)""",
                (
                    ident,
                    net,
                    debt_bps,
                    10000 - debt_bps,
                    debt,
                    net - debt,
                    self.gateway.clock(),
                ),
            )
            return dict(
                db.execute(
                    "SELECT * FROM revenue_ledger WHERE id=?", (ident,)
                ).fetchone()
            )

    def export(self, authority):
        self.gateway.approvals.require_owner(authority)
        with self.store.transaction() as db:
            self.gateway._check_stop(db)
            return [
                dict(row)
                for row in db.execute(
                    """SELECT kind,amount_cents,currency,debt_bps,upgrade_bps,
                debt_cents,upgrade_cents,executed FROM revenue_ledger ORDER BY created,id"""
                )
            ]


def reconcile(book):
    with book.store.transaction() as db:
        book.gateway._check_stop(db)
        return _totals(db)
