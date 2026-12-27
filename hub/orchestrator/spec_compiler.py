"""Compile untrusted text into a validated, bounded execution contract."""

from ..contracts import Tier
from .schemas import object_fields, string, strings, integer, parse

SPEC_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["goal", "guardrails", "phases", "acceptance", "breaker", "escalation"],
    "properties": {
        "goal": {
            "type": "object",
            "required": ["objective", "non_goals"],
            "additionalProperties": False,
            "properties": {
                "objective": {"type": "string"},
                "non_goals": {"type": "array", "items": {"type": "string"}},
            },
        },
        "guardrails": {
            "type": "object",
            "required": ["tier", "allowed_domains", "max_steps"],
            "additionalProperties": False,
            "properties": {
                "tier": {"enum": [t.value for t in Tier]},
                "allowed_domains": {"type": "array", "items": {"type": "string"}},
                "max_steps": {"type": "integer", "minimum": 1, "maximum": 20},
            },
        },
        "phases": {"type": "array", "items": {"type": "string"}},
        "acceptance": {"type": "array", "items": {"type": "string"}},
        "breaker": {
            "type": "object",
            "required": ["max_retries", "identical_failures"],
            "additionalProperties": False,
            "properties": {
                "max_retries": {"const": 2},
                "identical_failures": {"const": 2},
            },
        },
        "escalation": {"const": ["worker", "verifier", "owner"]},
    },
}


def validate(spec, tier, domains):
    object_fields(spec, SPEC_SCHEMA["required"])
    goal = object_fields(spec["goal"], ["objective", "non_goals"])
    string(goal["objective"])
    strings(goal["non_goals"])
    limits = object_fields(spec["guardrails"], ["tier", "allowed_domains", "max_steps"])
    if (
        limits["tier"] != tier.value
        or type(limits["allowed_domains"]) is not list
        or any(
            type(d) is not str or d not in domains for d in limits["allowed_domains"]
        )
    ):
        raise ValueError("guardrail expansion")
    integer(limits["max_steps"], 1, 20)
    strings(spec["phases"])
    strings(spec["acceptance"])
    if spec["breaker"] != {"max_retries": 2, "identical_failures": 2} or any(
        type(v) is not int for v in spec["breaker"].values()
    ):
        raise ValueError("breaker cannot be relaxed")
    if spec["escalation"] != ["worker", "verifier", "owner"]:
        raise ValueError("invalid escalation")
    return spec


def compile_spec(request: str, tier: Tier, domains=(), planner=None):
    string(request)
    if not isinstance(tier, Tier):
        raise ValueError("tier required")
    if planner:
        # The caller supplies a policy-bound planner. It cannot expand authority.
        spec = parse(planner(request, SPEC_SCHEMA, tier.value, list(domains)))
    else:
        spec = {
            "goal": {
                "objective": request,
                "non_goals": ["Unrequested changes or external side effects"],
            },
            "guardrails": {
                "tier": tier.value,
                "allowed_domains": list(domains),
                "max_steps": 20,
            },
            "phases": [
                "Identify relevant tools and evidence",
                "Gather or delegate bounded work",
                "Verify against acceptance criteria",
            ],
            "acceptance": [
                "Provide evidence receipts for tool-backed work",
                "Verifier checks claims against the request and receipts",
            ],
            "breaker": {"max_retries": 2, "identical_failures": 2},
            "escalation": ["worker", "verifier", "owner"],
        }
    return validate(spec, tier, domains)
