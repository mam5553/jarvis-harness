"""Owner-local shared room. External doors are recorded handoffs only."""

import os
import re
import unicodedata
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from hub.jarvis_memory import LocalJSON, new_item, safe_text

AGENTS = {
    "jarvis": "Local Jarvis",
    "claude": "Claude CLI",
    "operator_bot": "Operator Bot",
    "dot": "OpenAI Dot",
    "muse": "Meta Muse",
}
STATUSES = {"idle", "working", "waiting", "offline"}
CALL = re.compile(
    r"(?:\bhey,?\s+|(?<!\w)@)(jarvis|claude|operator[\s_]*bot|dot|muse)\b", re.I
)
PLAYBOOK = (
    "Keep shared work non-sensitive.",
    "Use clear, concise updates.",
    "Prioritize local work and owner approval.",
)
LIMIT = 100


def operator_bot_display_name() -> str:
    """Local-only display label override; never stored in tracked source."""
    raw = os.getenv("JARVIS_OPERATOR_BOT_NAME", "")
    label = "".join(
        c for c in unicodedata.normalize("NFKC", raw) if unicodedata.category(c) != "Cf"
    ).strip()
    if not label or len(label) > 40 or not label.isprintable():
        return AGENTS["operator_bot"]
    return label


def activity_preview(text: str) -> str:
    return text if len(text) <= 140 else text[:137] + "..."


class AgentHub:
    def __init__(
        self,
        directory: Path,
        jarvis_handler: Callable[[str], str] | None = None,
        claude_handler: Callable[[str], str] | None = None,
        screen: Callable[[str], Any] = safe_text,
    ) -> None:
        self.storage = LocalJSON(Path(directory) / "agent_hub.json")
        self.handlers = {"jarvis": jarvis_handler, "claude": claude_handler}
        self.screen = screen
        self._in_flight: set[str] = set()

    def _text(self, text: str, limit: int = 1000) -> str:
        text = safe_text(text, limit)
        self.screen(text)
        return text

    def _seed(self) -> dict:
        return {
            "active_agent": "jarvis",
            "claude_guard_enabled": True,
            "agents": {
                key: {
                    "status": "idle" if key == "jarvis" else "offline",
                    "activity": "Ready"
                    if key == "jarvis"
                    else "Awaiting local handoff",
                }
                for key in AGENTS
            },
            "activity_feed": [],
            "shared_room": [],
            "playbook": [self._text(item) for item in PLAYBOOK],
        }

    def snapshot(self) -> dict:
        with self.storage.lock:
            state = self.storage.read(self._seed)
            state["playbook"] = [self._text(item, 500) for item in state["playbook"]]
            for collection in ("shared_room", "activity_feed"):
                for item in state[collection]:
                    try:
                        item["text"] = self._text(item["text"], 4000)
                    except Exception:
                        item["text"] = "[Restricted text]"
            for agent in state["agents"].values():
                try:
                    agent["activity"] = activity_preview(
                        self._text(agent["activity"], 4000)
                    )
                except Exception:
                    agent["activity"] = "[Restricted text]"
            # Configuration only indicates a bridge is configured; never publish its value.
            state["agents"] = [
                {
                    "id": key,
                    "name": operator_bot_display_name()
                    if key == "operator_bot"
                    else name,
                    **state["agents"][key],
                    "configured": bool(os.getenv(f"JARVIS_{key.upper()}_BRIDGE"))
                    if key not in self.handlers
                    else self.handlers[key] is not None,
                }
                for key, name in AGENTS.items()
            ]
            return state

    def load_playbook(self, items: Iterable[str]) -> dict:
        cleaned = [self._text(item, 500) for item in items]
        if len(cleaned) > LIMIT:
            raise ValueError("too many playbook items")
        with self.storage.lock:
            state = self.storage.read(self._seed)
            state["playbook"] = cleaned
            self.storage.write(state)
            return self.snapshot()

    def _event(self, state: dict, agent: str, kind: str, text: str) -> None:
        self._append(state, "activity_feed", agent=agent, kind=kind, text=text)

    def _append(self, state: dict, collection: str, **fields: str) -> None:
        fields["text"] = self._text(fields["text"], 4000)
        state[collection] = (state[collection] + [{**new_item(), **fields}])[-LIMIT:]

    def select(
        self,
        *,
        active_agent: str | None = None,
        claude_guard_enabled: bool | None = None,
    ) -> dict:
        if active_agent is None and claude_guard_enabled is None:
            raise ValueError("select requires an agent or guard setting")
        if active_agent is not None and active_agent not in AGENTS:
            raise ValueError("unknown agent")
        if claude_guard_enabled is not None and type(claude_guard_enabled) is not bool:
            raise ValueError("invalid guard")
        with self.storage.lock:
            state = self.storage.read(self._seed)
            if active_agent is not None:
                state["active_agent"] = active_agent
                self._event(state, active_agent, "selected", "Active agent switched")
            if claude_guard_enabled is not None:
                state["claude_guard_enabled"] = claude_guard_enabled
                self._event(
                    state,
                    "claude",
                    "guard",
                    "Guard locked" if claude_guard_enabled else "Guard unlocked",
                )
            self.storage.write(state)
            return self.snapshot()

    def activity(self, *, agent: str, status: str, activity: str) -> dict:
        if agent not in AGENTS or status not in STATUSES:
            raise ValueError("invalid agent status")
        activity = self._text(activity)
        with self.storage.lock:
            state = self.storage.read(self._seed)
            state["agents"][agent] = {
                "status": status,
                "activity": activity_preview(activity),
            }
            self._event(state, agent, "activity", activity)
            self.storage.write(state)
            return self.snapshot()

    def message(
        self,
        *,
        text: str,
        target: str = "active",
        approve_claude: bool = False,
        channel: str = "text",
    ) -> dict:
        text = self._text(text)
        if (
            target not in (*AGENTS, "active", "room")
            or type(approve_claude) is not bool
            or channel not in ("text", "voice")
        ):
            raise ValueError("invalid message routing")
        with self.storage.lock:
            state = self.storage.read(self._seed)
            if target == "active":
                match = CALL.search(text)
                target = (
                    re.sub(r"[\s_]+", "", match[1].lower()).replace(
                        "operatorbot", "operator_bot"
                    )
                    if match
                    else state["active_agent"]
                )
            self._append(
                state,
                "shared_room",
                agent="owner",
                target=target,
                channel=channel,
                text=text,
            )
            self._event(state, target, "message", text)
            handler = self.handlers.get(target)
            if target == "room":
                result, reply = "broadcast", "Posted to shared room"
            elif (
                target == "claude"
                and state["claude_guard_enabled"]
                and not approve_claude
            ):
                result, reply = "guard_required", "Claude approval required"
            elif target == "jarvis" and handler is None:
                result, reply = "unavailable", "Local agent unavailable"
            elif handler is None:
                # TODO: authorize and wire each transport separately. No outbound calls.
                result, reply = "handoff", "Local handoff recorded; adapter unavailable"
            elif target in self._in_flight:
                result, reply = "busy", "Agent is already working"
            else:
                result, reply = "working", "Processing local request"
            if target != "room" and target not in self._in_flight:
                state["agents"][target] = {
                    "status": "working"
                    if result == "working"
                    else "offline"
                    if result == "unavailable"
                    else "waiting",
                    "activity": reply,
                }
            self._event(
                state,
                target,
                "guard-blocked" if result == "guard_required" else result,
                reply,
            )
            self.storage.write(state)
            if result == "working":
                self._in_flight.add(target)
        if result == "working":
            try:
                try:
                    reply = self._text(handler(text), 4000)
                    result = "reply"
                except Exception:
                    reply, result = (
                        "Local agent unavailable or response restricted",
                        "unavailable",
                    )
                with self.storage.lock:
                    state = self.storage.read(self._seed)
                    state["agents"][target] = {
                        "status": "idle" if result == "reply" else "offline",
                        "activity": activity_preview(reply),
                    }
                    self._append(
                        state,
                        "shared_room",
                        agent=target,
                        target="room",
                        channel=channel,
                        text=reply,
                    )
                    self._event(state, target, result, reply)
                    self.storage.write(state)
            finally:
                with self.storage.lock:
                    self._in_flight.discard(target)
        return {
            "result": result,
            "target": target,
            "reply": reply,
            "snapshot": self.snapshot(),
        }
