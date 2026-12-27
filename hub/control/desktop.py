"""Named desktop input and screened capture over an injected adapter."""

from hub.security.firewall import Source
from .gate import ControlDenied


class DesktopActions:
    def __init__(self, gate, session_id, adapter):
        self.gate = gate
        self.session_id = session_id
        self.adapter = adapter

    def execute(self, command, params, *, expected_window=None):
        with self.gate.access(self.session_id, "input", "desktop"):
            if type(params) is not dict:
                raise ControlDenied("invalid desktop parameters")
            if command == "focus_window" and set(params) == {"title"}:
                title = params["title"]
                if type(title) is str and 1 <= len(title) <= 80:
                    self.gate.gateway.screen(Source.TOOL, title)
                    if expected_window is not None:
                        self.adapter.validate_target(expected_window, command, params)
                    self.adapter.focus_window(title)
                    return
            if command == "hotkey" and set(params) == {"chord"}:
                chord = params["chord"]
                if chord in ("copy", "paste", "save", "alt_tab"):
                    if expected_window is not None:
                        self.adapter.validate_target(expected_window, command, params)
                    self.adapter.hotkey(chord)
                    return
            if command == "click" and set(params) == {"x", "y"}:
                x, y = params["x"], params["y"]
                if (
                    type(x) is int
                    and type(y) is int
                    and 0 <= x <= 10000
                    and 0 <= y <= 10000
                ):
                    if expected_window is not None:
                        self.adapter.validate_target(expected_window, command, params)
                    self.adapter.click(x, y)
                    return
            if command == "type" and set(params) == {"text"}:
                text = params["text"]
                if type(text) is str and 1 <= len(text) <= 200:
                    self.gate.gateway.screen(Source.TOOL, text)
                    if expected_window is not None:
                        self.adapter.validate_target(expected_window, command, params)
                    self.adapter.type_text(text)
                    return
            if command == "scroll" and set(params) == {"amount"}:
                amount = params["amount"]
                if type(amount) is int and -50 <= amount <= 50:
                    if expected_window is not None:
                        self.adapter.validate_target(expected_window, command, params)
                    self.adapter.scroll(amount)
                    return
            raise ControlDenied("desktop command denied")

    def frame_callback(self, text):
        with self.gate.access(self.session_id, "capture", "desktop"):
            return self.gate.gateway.screen(Source.SCREEN, text)

    def screenshot(self):
        with self.gate.access(self.session_id, "capture", "desktop"):
            return self.gate.gateway.screen(Source.SCREEN, self.adapter.screenshot())
