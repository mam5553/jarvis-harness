"""Frozen plain-text outreach templates."""

from types import MappingProxyType

TEMPLATES = MappingProxyType(
    {
        "warm_intro_v1": "Hello {business_name},\nI would like to discuss our business services in {city}.\nTo opt out: {unsubscribe}",
        "warm_followup_v1": "Hello {business_name},\nFollowing up on our business services in {city}.\nTo opt out: {unsubscribe}",
    }
)


def plain(value, *, unsubscribe=False):
    if type(value) is not str:
        raise ValueError("plain text required")
    rest = value.replace("{unsubscribe}", "") if unsubscribe else value
    if any(character in rest for character in "<>{}"):
        raise ValueError("HTML or unknown placeholder")
    return value


def render(template_id, business_name, city):
    if template_id not in TEMPLATES:
        raise ValueError("unknown template")
    return (
        TEMPLATES[template_id]
        .replace("{business_name}", plain(business_name))
        .replace("{city}", plain(city))
    )
