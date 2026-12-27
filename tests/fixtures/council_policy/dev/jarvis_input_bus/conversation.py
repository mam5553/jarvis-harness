"""Synthetic public fixture for the council policy review anchors."""

import re as _re

_COUNCIL_ASK = _re.compile(
    r"(?i)^\W*(?:(?:hey\s+)?jarvis[,\s]+)?(?:please\s+)?(?:ask|check\s+with|run\s+(?:it|this)\s+(?:by|past))\s+(?:the\s+)?(?:ai\s+)?council\b"
    r"|\bwhat\s+(?:does|would)\s+(?:the\s+)?(?:ai\s+)?council\s+(?:think|say|recommend)\b"
    r"|\bwhat\s+do\s+(?:the\s+)?other\s+ais?\s+(?:think|say)\b"
)


def council_gate(use_chat_tools, whole, typed, understood, text):
    # fmt: off
    council_requested = use_chat_tools and whole and typed and ((understood or {}).get('council') is True or bool(_COUNCIL_ASK.search(text or '')))
    # fmt: on
    return council_requested
