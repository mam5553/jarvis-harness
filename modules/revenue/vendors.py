"""Hosted voice configuration and disabled spend execution."""

import re

from hub.errors import IntegrationUnavailable
from hub.security.approvals import ApprovalDenied
from hub.orchestrator.schemas import object_fields
from .ledger import reconcile
from .schema import ensure


class VoiceVendor:
    def __init__(self, gateway):
        self.gateway = gateway
        self.store = gateway.store
        ensure(self.store)

    def save(self, authority, config):
        self.gateway.approvals.require_owner(authority)
        object_fields(
            config, ("provider", "mode", "handler", "script_id", "secret_slot")
        )
        if (
            config["provider"] not in ("retell", "vapi")
            or config["mode"] != "after_hours"
            or config["handler"] != "hosted_vendor"
            or config["secret_slot"] != "vault:voice_vendor"
            or type(config["script_id"]) is not str
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", config["script_id"])
        ):
            raise ValueError("invalid hosted voice configuration")
        self.gateway.ensure_secret_free(config)
        with self.store.transaction() as db:
            self.gateway._check_stop(db)
            db.execute(
                """INSERT INTO voice_vendor_config VALUES('after_hours',?,?,?,?,?)
                ON CONFLICT(id) DO UPDATE SET provider=excluded.provider,script_id=excluded.script_id""",
                tuple(
                    config[k]
                    for k in ("provider", "mode", "handler", "script_id", "secret_slot")
                ),
            )


def charge(book, quote):
    if (
        type(quote) is not dict
        or type(quote.get("price_cents")) is not int
        or quote["price_cents"] < 0
    ):
        raise ApprovalDenied("unknown spend")
    if quote["price_cents"] > 0 and reconcile(book)["net"] < 100000:
        raise ApprovalDenied("spend blocked before collected threshold")
    # TODO: separately review any future payment integration.
    raise IntegrationUnavailable("spend is a proposal, not a transfer")
