import json
from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest

from hub.agent_hub import AGENTS, AgentHub, LIMIT
from test_stage6_runtime import http_request, serve


@pytest.mark.parametrize(
    "phrase,agent",
    [
        ("Hey Jarvis", "jarvis"),
        ("Hey, Jarvis", "jarvis"),
        ("HEY CLAUDE", "claude"),
        ("Hey Operator Bot", "operator_bot"),
        ("@operatorbot", "operator_bot"),
        ("@operator_bot", "operator_bot"),
        ("Hey operator_bot", "operator_bot"),
        ("@dot", "dot"),
        ("Hey Muse", "muse"),
    ],
)
def test_routing(tmp_path, phrase, agent):
    hub = AgentHub(tmp_path, lambda text: "Ready")
    result = hub.message(text=f"{phrase}, review the plan", channel="voice")
    assert result["target"] == agent
    assert result["snapshot"]["shared_room"][0]["target"] == agent
    assert result["result"] == {"jarvis": "reply", "claude": "guard_required"}.get(
        agent, "handoff"
    )


def test_guard_and_persistence(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setenv("JARVIS_DOT_BRIDGE", "fixture-bridge")
    hub = AgentHub(tmp_path, claude_handler=lambda text: calls.append(text) or "Ready")
    assert hub.snapshot()["claude_guard_enabled"] is True
    assert {agent["id"] for agent in hub.snapshot()["agents"]} == set(AGENTS)
    hub.select(active_agent="claude")
    assert hub.message(text="Review plan")["result"] == "guard_required"
    assert calls == []
    assert hub.message(text="Review plan", approve_claude=True)["result"] == "reply"
    hub.select(claude_guard_enabled=False)
    assert hub.message(text="Review plan")["result"] == "reply"
    assert len(calls) == 2
    assert hub.message(text="@claude review", target="room")["result"] == "broadcast"
    assert len(calls) == 2
    restored = AgentHub(tmp_path).snapshot()
    assert restored["active_agent"] == "claude"
    assert restored["claude_guard_enabled"] is False
    assert "fixture-bridge" not in json.dumps(restored)
    configured = {agent["id"]: agent["configured"] for agent in restored["agents"]}
    assert configured["dot"] is True
    assert configured["jarvis"] is False


def test_embedded_tag_and_unavailable(tmp_path):
    hub = AgentHub(tmp_path)
    for text in ("foo@dot", "user@jarvis", "é@dot"):
        hub.select(active_agent="muse")
        assert hub.message(text=text)["target"] == "muse"
    result = hub.message(text="Hey, Jarvis")
    assert result["result"] == "unavailable"
    assert result["snapshot"]["agents"][0]["status"] == "offline"


def test_busy_and_interrupted_handler(tmp_path):
    started, release = Event(), Event()

    def handler(text):
        started.set()
        assert release.wait(5)
        raise KeyboardInterrupt

    hub = AgentHub(tmp_path, handler)
    with ThreadPoolExecutor(max_workers=1) as executor:
        pending = executor.submit(hub.message, text="Review plan")
        try:
            assert started.wait(5)
            assert hub.message(text="Review another plan")["result"] == "busy"
        finally:
            release.set()
        with pytest.raises(KeyboardInterrupt):
            pending.result(timeout=5)
    hub.handlers["jarvis"] = lambda text: "Ready"
    assert hub.message(text="Review plan")["result"] == "reply"


def test_preview_and_persisted_screening(tmp_path):
    reply = "Public plan " * 30
    hub = AgentHub(tmp_path, lambda text: reply.strip())
    result = hub.message(text="Review plan")
    activity = result["snapshot"]["agents"][0]["activity"]
    assert len(activity) <= 140 and activity.endswith("...")
    assert result["reply"] == reply.strip()
    with hub.storage.lock:
        state = hub.storage.read(hub._seed)
        state["shared_room"][0]["text"] = "owner_code"
        state["activity_feed"][0]["text"] = "sample@example.invalid"
        state["agents"]["jarvis"]["activity"] = "password"
        hub.storage.write(state)
    snapshot = hub.snapshot()
    assert snapshot["shared_room"][0]["text"] == "[Restricted text]"
    assert snapshot["activity_feed"][0]["text"] == "[Restricted text]"
    assert snapshot["agents"][0]["activity"] == "[Restricted text]"


def test_privacy_and_bounds(tmp_path):
    hub = AgentHub(tmp_path, lambda text: "password")
    original = hub.snapshot()
    for write in (
        lambda: hub.message(text="password"),
        lambda: hub.activity(agent="dot", status="working", activity="password"),
        lambda: hub.load_playbook(["Public plan", "password"]),
    ):
        with pytest.raises(ValueError):
            write()
        assert hub.snapshot() == original
    assert hub.message(text="Review plan")["result"] == "unavailable"
    hub.load_playbook(["Public plan"])
    for _ in range(LIMIT + 1):
        hub.activity(agent="dot", status="working", activity="Review plan")
    snapshot = hub.snapshot()
    assert len(snapshot["activity_feed"]) == LIMIT
    assert snapshot["playbook"] == ["Public plan"]
    assert "password" not in json.dumps(snapshot)


def test_authenticated_api(tmp_path, monkeypatch):
    with serve(tmp_path) as handle:
        runtime = handle.runtime
        base = "/api/agent-hub"
        assert http_request(runtime, "GET", base, auth=False)[0].status == 401
        assert (
            http_request(
                runtime,
                "POST",
                base + "/message",
                auth=False,
                payload={"text": "Review plan"},
            )[0].status
            == 401
        )
        assert http_request(runtime, "GET", base)[0].status == 200
        assert http_request(runtime, "GET", "/agent_hub.js")[0].status == 200
        assert (
            http_request(
                runtime, "POST", base + "/select", payload={"active_agent": "dot"}
            )[0].status
            == 403
        )

        def post(action, payload):
            response, raw = http_request(
                runtime, "POST", base + "/" + action, csrf=runtime.csrf, payload=payload
            )
            return response.status, json.loads(raw)

        assert post("select", {"active_agent": "dot"})[1]["active_agent"] == "dot"
        assert post("message", {"text": "Review plan"})[1]["result"] == "handoff"
        assert (
            post("message", {"text": "@claude review plan"})[1]["result"]
            == "guard_required"
        )
        assert (
            post(
                "activity",
                {"agent": "dot", "status": "waiting", "activity": "Review plan"},
            )[0]
            == 200
        )
        assert post("message", {"text": "password"})[0] == 400
        assert post("message", {"text": "sample@example.invalid"})[0] == 400
        assert post("message", {"text": "owner_code"})[0] == 400
        assert post("message", {"text": runtime.owner_code})[0] == 400
        assert post("select", {})[0] == 400
        assert post("select", {"claude_guard_enabled": "false"})[0] == 400
        monkeypatch.setattr(
            runtime.command_center, "ask_ollama", lambda *args: ("Ready", "fixture")
        )
        assert post("message", {"text": "@jarvis review plan"})[1]["reply"] == "Ready"

        def offline(*args):
            raise RuntimeError("Local model unavailable")

        monkeypatch.setattr(runtime.command_center, "ask_ollama", offline)
        status, result = post("message", {"text": "Hey, Jarvis"})
        assert status == 200
        assert result["result"] == "unavailable"
        assert result["snapshot"]["agents"][0]["status"] == "offline"


def test_operator_bot_display_name_override(monkeypatch):
    from hub.agent_hub import operator_bot_display_name

    monkeypatch.delenv("JARVIS_OPERATOR_BOT_NAME", raising=False)
    assert operator_bot_display_name() == "Operator Bot"
    monkeypatch.setenv("JARVIS_OPERATOR_BOT_NAME", "Local Helper")
    assert operator_bot_display_name() == "Local Helper"
    monkeypatch.setenv("JARVIS_OPERATOR_BOT_NAME", "   ")
    assert operator_bot_display_name() == "Operator Bot"
    monkeypatch.setenv("JARVIS_OPERATOR_BOT_NAME", "x" * 41)
    assert operator_bot_display_name() == "Operator Bot"
