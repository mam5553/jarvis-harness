"""Fixed class and command policy."""

from types import MappingProxyType

CLASSES = MappingProxyType(
    {
        "sensor": ("read_only", (), None),
        "appliance": ("read_only", (), None),
        "light": ("safe_control", ("on", "off"), None),
        "timer": ("safe_control", ("set_timer",), None),
        "lock": ("approval_required", ("lock", "unlock"), "sensitive_device"),
        "garage": ("approval_required", ("open", "close"), "sensitive_device"),
        "thermostat": ("approval_required", ("set_heat",), "sensitive_device"),
        "messaging": ("approval_required", ("send",), "send"),
        "spending": ("approval_required", ("spend",), "spend"),
    }
)
PARAMS = MappingProxyType(
    {
        "set_timer": frozenset({"seconds"}),
        "set_heat": frozenset({"celsius"}),
        "send": frozenset({"destination", "body"}),
        "spend": frozenset({"amount_cents", "currency"}),
    }
)
