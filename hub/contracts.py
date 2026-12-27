from enum import StrEnum
from .errors import IntegrationUnavailable


class Tier(StrEnum):
    PRIVATE = "tier1_private"
    OPS = "tier2_ops"
    PUBLIC = "tier3_public"


class Slot(StrEnum):
    MODEL = "model"
    MEMORY = "memory"
    BROWSER = "browser"
    DESKTOP = "desktop"
    FIREWALL = "firewall"
    VOICE = "voice"
    DEVICES = "devices"
    REVENUE = "revenue"


def resolve(slot: Slot, tier: Tier):
    # TODO Stage 1: bind only policy-checked adapters behind the gateway.
    raise IntegrationUnavailable("All integrations disabled in Stage 0")
