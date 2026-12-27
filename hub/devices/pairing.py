"""Pure validation of fixture advertisements and command inputs."""

from ipaddress import ip_address, ip_network
import json
from pathlib import Path
import re

from hub.devices.policy import PARAMS
from hub.security.gateway import GatewayDenied

SCHEMAS = Path(__file__).resolve().parents[2] / "schemas" / "devices"
LAN = tuple(
    ip_network(net)
    for net in (
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "fe80::/10",
    )
)


def validate(value, schema):
    """Validate the restricted JSON schema vocabulary used by device contracts."""
    kind = schema.get("type")
    if kind == "object":
        if type(value) is not dict:
            raise GatewayDenied("invalid device input")
        properties = schema["properties"]
        if not set(schema.get("required", ())) <= value.keys() <= properties.keys():
            raise GatewayDenied("invalid device fields")
        for key, item in value.items():
            validate(item, properties[key])
    elif kind == "string":
        if (
            type(value) is not str
            or not schema.get("minLength", 0)
            <= len(value)
            <= schema.get("maxLength", float("inf"))
            or ("pattern" in schema and not re.fullmatch(schema["pattern"], value))
        ):
            raise GatewayDenied("invalid device string")
    elif kind == "integer":
        if (
            type(value) is not int
            or not schema["minimum"] <= value <= schema["maximum"]
        ):
            raise GatewayDenied("invalid device integer")
    if "enum" in schema and value not in schema["enum"]:
        raise GatewayDenied("invalid device choice")


def check(value, name):
    validate(
        value, json.loads((SCHEMAS / f"{name}.schema.json").read_text(encoding="utf-8"))
    )


def admit(ad):
    check(ad, "advertisement")
    host, source = ad["host"], ad["source"]
    if source == "home_assistant":
        allowed = host in ("127.0.0.1", "homeassistant.local")
    elif source == "mqtt":
        allowed = host == "127.0.0.1"
    else:
        try:
            allowed = any(ip_address(host) in net for net in LAN)
        except ValueError:
            allowed = False
    if not allowed:
        raise GatewayDenied("non-local device address")
    return dict(ad)


def command_request(request):
    check(request, "command")
    if request["params"].keys() != PARAMS.get(request["command"], frozenset()):
        raise GatewayDenied("invalid command parameters")
    return {**request, "params": dict(request["params"])}
