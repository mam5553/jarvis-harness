"""Parse fixture mDNS advertisements. TODO: authorized live discovery."""

from hub.devices.pairing import admit
from hub.errors import IntegrationUnavailable
from hub.security.gateway import GatewayDenied


def browse():
    raise IntegrationUnavailable("mdns browsing disabled")


def parse(fixture):
    txt = fixture.get("txt", {})
    if fixture.get("service_type") != "_jarvis-device._tcp.local." or set(txt) != {
        "id",
        "fp",
        "class",
    }:
        raise GatewayDenied("invalid mdns advertisement")
    return admit(
        {
            "name": txt["id"],
            "fingerprint": txt["fp"],
            "device_class": txt["class"],
            "host": fixture.get("host"),
            "port": fixture.get("port"),
            "source": "mdns",
        }
    )


to_advertisement = parse
