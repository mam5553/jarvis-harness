"""Fixture commissioning. TODO: authorized Matter transport."""

from hashlib import sha256
from hmac import compare_digest

from hub.devices.pairing import admit
from hub.security.gateway import GatewayDenied


def passcode_sha256(code):
    if type(code) is not str or not code.isascii() or not code.isdecimal():
        raise GatewayDenied("invalid fixture passcode")
    return sha256(code.encode("ascii")).hexdigest()


def to_advertisement(fixture):
    if "passcode" in fixture:
        hashed = passcode_sha256(fixture["passcode"])
        if "passcode_sha256" in fixture and not compare_digest(
            hashed, fixture["passcode_sha256"]
        ):
            raise GatewayDenied("fixture passcode mismatch")
    return admit(
        {
            **{
                key: fixture.get(key)
                for key in ("name", "fingerprint", "device_class", "host", "port")
            },
            "source": "matter",
        }
    )
