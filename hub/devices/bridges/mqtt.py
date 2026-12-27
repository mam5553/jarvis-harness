"""Fixture message validation. TODO: authorized MQTT transport."""

import re

from hub.devices.pairing import admit, command_request
from hub.security.gateway import GatewayDenied


def to_advertisement(fixture):
    return admit({**fixture, "source": "mqtt"})


def _payload(message, suffix):
    topic = message.get("topic")
    if type(topic) is not str:
        raise GatewayDenied("invalid MQTT topic")
    match = re.fullmatch(r"jarvis/devices/([0-9a-f]{64})/" + suffix, topic)
    payload = message.get("payload")
    if not match or type(payload) is not dict or payload.get("fingerprint") != match[1]:
        raise GatewayDenied("unlisted MQTT topic or identity")
    return payload


def to_reading(message):
    payload = _payload(message, "state")
    if set(payload) != {"fingerprint", "state"} or payload["state"] not in (
        "ok",
        "offline",
    ):
        raise GatewayDenied("invalid reading")
    return {"state": payload["state"]}


def to_command(message):
    return command_request(_payload(message, "cmd"))
