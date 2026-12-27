"""Offline audit fixtures and disabled vendor adapter."""

from hub.security.approvals import ApprovalDenied
from hub.security.firewall import Source
from hub.security.gateway import IntegrationUnavailable, object_fields, string


class AuditRunner:
    def __init__(self, book, authority):
        self.book = book
        self.authority = authority

    def run(self, fixture):
        self.book._authorize(self.authority)
        object_fields(fixture, ("source", "business_name", "city", "host"))
        if fixture["source"] not in ("playwright_fixture", "outscraper_fixture"):
            raise ValueError("invalid audit fixture source")
        for key, limit in (("business_name", 120), ("city", 80), ("host", 253)):
            string(fixture[key], limit)
        self.book.gateway.screen(Source.WEB, fixture)
        return self.book.insert(
            self.authority,
            {
                "source": "playwright_audit"
                if fixture["source"] == "playwright_fixture"
                else "outscraper_fixture",
                "business_name": fixture["business_name"],
                "contact_email": None,
                "contact_phone": None,
            },
        )


class Outscraper:
    def quote(self, quote):
        if (
            type(quote) is not dict
            or type(quote.get("price_cents")) is not int
            or quote["price_cents"] < 0
        ):
            raise ApprovalDenied("unknown spend")
        if quote["price_cents"] > 0:
            raise ApprovalDenied("spend blocked before collected threshold")
        return 0

    def fetch(self, *args, **kwargs):
        # TODO: separately review and authorize the vendor adapter.
        raise IntegrationUnavailable("outscraper disabled")
