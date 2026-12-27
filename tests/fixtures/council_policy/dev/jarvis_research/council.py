"""Synthetic public fixture for the council policy review anchors."""

# Supplied by the review harness when ask() is executed in isolation.
KILL_SWITCH = None
cloud_ask = None


def reserve(question):
    return None, []


def ask(question, timeout):
    if (
        KILL_SWITCH.exists()
        or cloud_ask.KILL_SWITCH.exists()
        or cloud_ask.FORCE_OFF
        or timeout <= 2
    ):
        return ""
    stamp, members = reserve(question)
    if not members:
        return "No council member is available within the current usage limits."
    return ""
