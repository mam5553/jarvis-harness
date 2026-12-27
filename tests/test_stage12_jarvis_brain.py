"""Stage 12 local memory, task and interactive inference contracts."""

import io
import json
from types import SimpleNamespace

import pytest

from hub.command_center import OllamaUnavailable, health_breakdown
from hub.jarvis_memory import JarvisMemory
from hub.jarvis_tasks import JarvisTasks
from test_stage11_command_center import request, telemetry as telemetry_fixture  # noqa: F401
from test_stage6_runtime import serve


def test_memory_and_tasks_persist(tmp_path):
    memory = JarvisMemory(tmp_path)
    assert memory.snapshot()["owner_profile"]["name"] == "Owner"
    fact = memory.add("Prefer short answers", "preference")["learned_facts"][0]
    assert JarvisMemory(tmp_path).snapshot()["learned_facts"] == [fact]
    assert memory.forget(fact["id"], exact=True)[1] == 1
    assert memory.snapshot()["learned_facts"] == []
    tasks = JarvisTasks(tmp_path)
    assert len(tasks.snapshot()) == 3
    task = tasks.add("Prepare sample clips", 2)["task"]
    assert tasks.patch(task["id"], status="done")["task"]["status"] == "done"
    for item in tasks.snapshot():
        tasks.delete(item["id"])
    assert JarvisTasks(tmp_path).snapshot() == []


@pytest.mark.parametrize(
    "value",
    [
        "password is placeholder",
        "owner_code placeholder",
        "seed phrase placeholder",
        "demo@example.invalid",
        "DOB placeholder",
        "debt target 12345",
        "target is " + chr(36) + "12345",
        "SSN placeholder",
        "phone 555-010-1234",
        "123 Example Street",
        "wallet key placeholder",
        "access token placeholder",
    ],
)
def test_restricted_memory(tmp_path, value):
    memory = JarvisMemory(tmp_path)
    with pytest.raises(ValueError):
        memory.add(value)
    assert memory.snapshot()["learned_facts"] == []
    with pytest.raises(ValueError):
        JarvisTasks(tmp_path).add(value)


def test_health():
    score, details = health_breakdown(5, 42, 40)
    assert score == 74
    assert details["ram_pressure"] == 26.2
    assert details["thermal_pressure"] == 10
    assert details["limiting_factor"] == "ram_pressure"
    assert health_breakdown(None, 90, 85)[0] == 0
    assert health_breakdown(None, None, None)[0] is None


def test_chat_and_http(tmp_path):
    with serve(tmp_path) as handle:
        rt = handle.runtime

        def chat(text):
            code, result = request(
                rt, "POST", "/api/command", {"text": text, "channel": "text"}
            )
            assert code == 200
            return result["reply"]

        assert "Saved" in chat("Remember that I prefer concise replies")
        assert "Forgot" in chat("Forget that concise replies")
        assert "Added Wave 1" in chat("Add a Wave 1 task: Prepare sample clips")
        assert "Completed" in chat("Complete task Prepare sample clips")
        assert "waiting" in chat("Queue an approval to review a draft")
        code, state = request(rt, "GET", "/api/command-center")
        assert code == 200
        assert len(state["tasks"]) == 4 and state["memory"]["learned_facts"] == []
        assert state["summary"]["pending_approvals"] == 1
        assert "review a draft" in state["approvals"][0]["label"]
        assert request(rt, "GET", "/api/memory")[0] == 200
        code, state = request(rt, "POST", "/api/memory", {"text": "Test preference"})
        assert code == 200
        ident = state["learned_facts"][0]["id"]
        assert request(rt, "DELETE", "/api/memory/" + ident)[1]["learned_facts"] == []
        assert (
            request(rt, "POST", "/api/memory", {"text": "Sample fact"}, False)[0] == 403
        )
        assert request(rt, "POST", "/api/memory", {"text": "private_code placeholder"})[
            0
        ] in (400, 503)
        assert request(rt, "GET", "/api/tasks")[0] == 200
        code, state = request(
            rt, "POST", "/api/tasks", {"title": "Review clips", "wave": 2}
        )
        assert code == 200
        path = "/api/tasks/" + state["task"]["id"]
        assert (
            request(rt, "PATCH", path, {"status": "done"})[1]["task"]["status"]
            == "done"
        )
        assert len(request(rt, "DELETE", path)[1]["tasks"]) == 4
        assert request(rt, "GET", "/api/private/financials")[0] == 403


def test_ollama_context_and_guards(tmp_path, monkeypatch):
    with serve(tmp_path) as handle:
        rt = handle.runtime
        center = rt.command_center
        center.memory.add("Prefer concise responses")
        center.tasks.add("Plan clip exports")
        monkeypatch.setattr(center, "ollama_models", lambda: ["qwen3:8b"])
        monkeypatch.setattr(rt.scheduler, "permits", lambda **kw: False)
        monkeypatch.setattr(
            rt.scheduler,
            "safety_decision",
            lambda: SimpleNamespace(action="throttle", reasons=("vram_ceiling",)),
        )
        calls = []

        def http(req, timeout):
            if isinstance(req, str):
                assert req.endswith("/api/ps") and timeout == 1.5
                return io.BytesIO(b'{"models":[{"name":"qwen3:8b"}]}')
            calls.append(json.loads(req.data))
            assert timeout == 60
            return io.BytesIO(b'{"message":{"content":"<think>hidden</think>"}}')

        monkeypatch.setattr("hub.command_center.urlopen", http)
        history = [
            {"command": "Earlier question", "reply": "Earlier answer"},
            {"command": "password placeholder", "reply": ""},
        ]
        reply, model = center.ask_ollama("Explain hardware", center.summary(), history)
        assert "empty reply" in reply and model == "qwen3:8b"
        messages = calls[0]["messages"]
        system = messages[0]["content"]
        for phrase in (
            "Owner",
            "Wave 4",
            "Hardware Pulse",
            "Playwright",
            "Prefer concise responses",
            "Plan clip exports",
        ):
            assert phrase in system
        assert "Earlier question" in json.dumps(messages)
        assert "password placeholder" not in json.dumps(messages)
        assert rt.private_code not in system and rt.owner_code not in system
        monkeypatch.setattr(
            rt.scheduler,
            "safety_decision",
            lambda: SimpleNamespace(
                action="throttle", reasons=("gpu_temp_throttle", "vram_ceiling")
            ),
        )
        with pytest.raises(OllamaUnavailable, match="Thermal"):
            center.ask_ollama("Hello", center.summary(), [])
        rt.enable_lite()
        with pytest.raises(OllamaUnavailable, match="Lite Mode"):
            center.ask_ollama("Hello", center.summary(), [])
        rt.kill()
        with pytest.raises(OllamaUnavailable, match="Kill Switch"):
            center.ask_ollama("Hello", center.summary(), [])
        assert len(calls) == 1
