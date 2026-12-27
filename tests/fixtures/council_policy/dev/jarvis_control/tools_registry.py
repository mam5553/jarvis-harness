"""Synthetic public fixture for the council policy review anchors."""


class TurnTools:
    def __init__(self, tools, allow=None):
        self.tools = list(tools)
        self.allow = allow


def select_tools(tools, council_requested, tools_enabled):
    session = TurnTools(tools, allow=lambda entry: True)
    return session
