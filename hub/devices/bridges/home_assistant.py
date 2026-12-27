"""Fixture entity conversion. TODO: authorized Home Assistant transport."""

from hub.devices.pairing import admit
from hub.security.gateway import GatewayDenied

DOMAINS = {
    "binary_sensor": "sensor",
    "sensor": "sensor",
    "switch": "appliance",
    "light": "light",
    "timer": "timer",
    "lock": "lock",
    "cover": "garage",
    "climate": "thermostat",
}


def to_advertisement(fixture):
    entity = fixture.get("entity_id", "")
    attributes = fixture.get("attributes", {})
    if type(fixture.get("state")) is not str or not isinstance(entity, str):
        raise GatewayDenied("invalid entity fixture")
    return admit(
        {
            "name": entity,
            "fingerprint": attributes.get("fingerprint"),
            "device_class": DOMAINS.get(entity.partition(".")[0]),
            "host": fixture.get("host", "homeassistant.local"),
            "port": fixture.get("port", 8123),
            "source": "home_assistant",
        }
    )
