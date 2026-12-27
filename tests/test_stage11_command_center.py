"""Stage 11 HTTP contracts using the isolated runtime fixtures."""

import io
import json
from pathlib import Path

import pytest

from hub.command_center import THEMES, CommandCenter, pick_chat_model, resolve_cli
from test_stage6_runtime import http_request, serve


@pytest.fixture(autouse=True)
def telemetry(monkeypatch):
    def offline(*args, **kwargs):
        raise OSError("offline fixture")

    monkeypatch.setattr("hub.command_center.urlopen", offline)
    monkeypatch.setattr("hub.command_center.resolve_cli", lambda binary: None)
    monkeypatch.setattr(
        "hub.command_center.hardware",
        lambda: {
            "cpu_percent": 10,
            "ram_used_gb": 8,
            "ram_total_gb": 32,
            "gpu_temp": None,
            "tailscale": "Unavailable",
            "health_percent": 75,
        },
    )


def request(runtime, method, path, data=None, csrf=True):
    response, raw = http_request(
        runtime, method, path, payload=data, csrf=runtime.csrf if csrf else None
    )
    return response.status, json.loads(raw)


def test_cockpit_and_assets(tmp_path):
    with serve(tmp_path) as handle:
        rt = handle.runtime
        response, raw = http_request(rt, "GET", "/")
        assert response.status == 200
        for label in (
            "JARVIS",
            "INCOME WAVES",
            "Talk to Jarvis",
            "Command Jarvis",
            "OWNER PRIVATE VAULT",
        ):
            assert label.encode() in raw
        for forbidden in (
            "Local AI OS",
            "Road to $12,345",
            "$12,345",
            rt.owner_code,
            rt.private_code,
        ):
            assert forbidden.encode() not in raw
        for tag in (
            b'content="width=device-width, initial-scale=1, viewport-fit=cover"',
            b'name="apple-mobile-web-app-capable" content="yes"',
            b'name="mobile-web-app-capable" content="yes"',
            b'name="apple-mobile-web-app-status-bar-style" content="black-translucent"',
            b'name="apple-mobile-web-app-title" content="JARVIS"',
            b'name="theme-color" content="#07090D"',
            b"<title>JARVIS</title>",
        ):
            assert tag in raw
        assert b'id="financial-data" hidden></pre>' in raw
        for asset, media in (
            ("command_center.css", "text/css"),
            ("command_center.js", "text/javascript"),
        ):
            result, _ = http_request(rt, "GET", "/" + asset)
            assert result.status == 200
            assert result.getheader("Content-Type").startswith(media)


def test_snapshot_and_commands(tmp_path):
    with serve(tmp_path) as handle:
        rt = handle.runtime
        status, state = request(rt, "GET", "/api/command-center")
        assert status == 200
        assert len(state["council"]) == 6
        assert len(state["ops_watches"]) == 4
        assert len(state["income_waves"]) == 4
        assert len(state["modules"]) == 10
        assert state["hardware"]["ram_total_gb"] == 32
        assert state["prefs"] == {"theme": THEMES[0], "view_mode": "auto"}
        for channel in ("text", "voice"):
            data = {"text": "status", "channel": channel}
            assert request(rt, "POST", "/api/command", data, False)[0] == 403
            code, result = request(rt, "POST", "/api/command", data)
            assert code == 200
            assert result["reply"] == result["summary"]["text"]
            assert result["conversation"][-1]["channel"] == channel
        _, result = request(
            rt, "POST", "/api/command", {"text": rt.private_code, "channel": "text"}
        )
        assert rt.private_code not in json.dumps(result)


def test_registry_and_preferences(tmp_path):
    with serve(tmp_path) as handle:
        rt = handle.runtime
        data = {"kind": "ops_watch", "name": "Workshop", "status": "Daily"}
        assert request(rt, "POST", "/api/modules", data, False)[0] == 403
        code, state = request(rt, "POST", "/api/modules", data)
        assert code == 200
        item = state["modules"][-1]
        path = "/api/modules/" + item["id"]
        assert request(rt, "PATCH", path, {"enabled": False}, False)[0] == 403
        assert request(rt, "PATCH", path, {"enabled": False})[0] == 200
        assert request(rt, "GET", "/api/modules")[1]["modules"][-1]["enabled"] is False
        assert request(rt, "DELETE", path, csrf=False)[0] == 403
        assert request(rt, "DELETE", path)[0] == 200
        assert len(request(rt, "GET", "/api/modules")[1]["modules"]) == 10
        # Simulate a saved state from before the layout preference existed.
        legacy = rt.command_center.load()
        del legacy["prefs"]["view_mode"]
        rt.command_center.path.write_text(json.dumps(legacy), encoding="utf-8")
        assert (
            request(rt, "GET", "/api/command-center")[1]["prefs"]["view_mode"] == "auto"
        )
        for mode in ("auto", "desktop", "mobile"):
            code, state = request(rt, "POST", "/api/prefs", {"view_mode": mode})
            assert code == 200
            assert state["prefs"] == {"theme": THEMES[0], "view_mode": mode}
        for mode in ("invalid", None, [], True):
            assert request(rt, "POST", "/api/prefs", {"view_mode": mode})[0] == 400
        assert (
            request(rt, "POST", "/api/prefs", {"view_mode": "desktop"}, False)[0] == 403
        )
        assert (
            request(
                rt, "POST", "/api/prefs", {"theme": THEMES[1], "view_mode": "invalid"}
            )[0]
            == 400
        )
        assert request(rt, "GET", "/api/command-center")[1]["prefs"] == {
            "theme": THEMES[0],
            "view_mode": "mobile",
        }
        for theme in THEMES:
            assert request(rt, "POST", "/api/prefs", {"theme": theme})[0] == 200
        assert request(rt, "POST", "/api/prefs", {"theme": "invalid"})[0] == 400
        assert (
            request(rt, "GET", "/api/command-center")[1]["prefs"]["theme"] == THEMES[-1]
        )
        assert (
            request(
                rt,
                "POST",
                "/api/waves/progress",
                {"id": 1, "progress": 71, "status": "Live"},
            )[0]
            == 200
        )
        assert (
            request(rt, "POST", "/api/waves/progress", {"id": 1, "progress": 101})[0]
            == 400
        )
        assert rt.command_center.load()["income_waves"][0]["progress"] == 71
    with serve(tmp_path) as handle:
        assert handle.runtime.command_center.load()["prefs"] == {
            "theme": THEMES[-1],
            "view_mode": "mobile",
        }


def test_wave_guard_and_invalid_state(tmp_path):
    with serve(tmp_path) as handle:
        rt = handle.runtime
        assert request(rt, "POST", "/api/waves/run", {}, False)[0] == 403
        request(rt, "POST", "/api/mode/lite")
        code, result = request(rt, "POST", "/api/waves/run", {})
        assert code == 200 and result["ran"] is False
        request(rt, "POST", "/api/mode/full")
        request(rt, "POST", "/api/control/kill")
        assert request(rt, "POST", "/api/waves/run", {})[1]["ran"] is False
        rt.command_center.path.write_text("{}", encoding="utf-8")
        assert request(rt, "GET", "/api/command-center")[0] == 503
        assert request(rt, "POST", "/api/prefs", {"theme": THEMES[0]})[0] == 400


def test_approval_decisions_are_bound_and_redacted(tmp_path):
    from hub.orchestrator.schemas import digest
    from hub.security.approvals import Action

    with serve(tmp_path) as handle:
        rt = handle.runtime
        payload = {"body": "synthetic approval contents"}
        for ident in ("fixture-a", "fixture-b"):
            action = Action(
                ident,
                "jarvis",
                "tier2_ops",
                "fixture",
                "send",
                "fixture-destination",
                digest(payload),
            )
            handle.briefing.queue(action, payload)
        state = request(rt, "GET", "/api/command-center")[1]
        assert state["summary"]["pending_approvals"] == 2
        assert "synthetic approval contents" not in json.dumps(state)
        assert "fixture-destination" not in json.dumps(state)
        first, second = state["approvals"]
        data = {"id": first["id"], "decision": "approve"}
        assert request(rt, "POST", "/api/approvals/decide", data, False)[0] == 403
        assert request(rt, "POST", "/api/approvals/decide", data)[0] == 200
        assert request(rt, "POST", "/api/approvals/decide", data)[0] == 400
        assert (
            request(
                rt,
                "POST",
                "/api/approvals/decide",
                {"id": second["id"], "decision": "reject"},
            )[0]
            == 200
        )
        assert request(rt, "GET", "/api/command-center")[1]["approvals"] == []
        with rt.hub.store.transaction() as db:
            assert (
                db.execute("SELECT count(*) FROM gateway_approvals").fetchone()[0] == 1
            )


def test_freeform_history_and_clear(tmp_path, monkeypatch):
    calls = []

    def answer(self, prompt, summary, history):
        calls.append((prompt, history))
        return "<think>discard</think>First line.\nSecond line.", "qwen3:8b"

    monkeypatch.setattr(CommandCenter, "ask_ollama", answer)
    with serve(tmp_path) as handle:
        rt = handle.runtime
        data = {"text": "Explain why waves break on beaches", "channel": "text"}
        code, result = request(rt, "POST", "/api/command", data)
        assert code == 200
        assert result["door"] == "Local Ollama"
        assert result["model"] == "qwen3:8b"
        assert result["reply"] == "First line.\nSecond line."
        assert calls == [(data["text"], [])]
        saved = json.loads(rt.command_center.path.read_text(encoding="utf-8"))
        assert saved["conversation"] == result["conversation"]
    with serve(tmp_path) as handle:
        rt = handle.runtime
        assert (
            request(rt, "GET", "/api/command-center")[1]["conversation"]
            == saved["conversation"]
        )
        request(rt, "POST", "/api/command", {"text": "Tell me more", "channel": "text"})
        assert [
            {k: v for k, v in turn.items() if k != "origins"} for turn in calls[-1][1]
        ] == [
            {k: v for k, v in turn.items() if k != "origins"}
            for turn in saved["conversation"]
        ]
        assert request(rt, "POST", "/api/conversation/clear", {}, False)[0] == 403
        assert (
            request(rt, "POST", "/api/conversation/clear", {})[1]["conversation"] == []
        )
        assert rt.command_center.conversation == []


def test_explicit_doors_and_kill(tmp_path, monkeypatch):
    calls = []
    for method, model in (
        ("ask_grok_cli", "Grok CLI"),
        ("ask_codex_cli", "Codex CLI"),
        ("ask_ollama", "qwen3:8b"),
    ):

        def answer(self, prompt, *args, model=model):
            calls.append((model, prompt))
            return "Real answer fixture", model

        monkeypatch.setattr(CommandCenter, method, answer)
    with serve(tmp_path) as handle:
        rt = handle.runtime
        for target, model in (
            ("grok", "Grok CLI"),
            ("codex", "Codex CLI"),
            ("ollama", "qwen3:8b"),
        ):
            code, result = request(
                rt,
                "POST",
                "/api/command",
                {
                    "text": "status",
                    "channel": "text",
                    "target": target,
                },
            )
            assert code == 200 and result["model"] == model
            assert calls[-1] == (model, "status")
        for prefix, model in (
            ("grok", "Grok CLI"),
            ("codex", "Codex CLI"),
            ("ollama", "qwen3:8b"),
            ("council", "qwen3:8b"),
        ):
            result = request(
                rt,
                "POST",
                "/api/command",
                {
                    "text": prefix + ": Explain tides",
                    "channel": "text",
                },
            )[1]
            assert result["model"] == model and calls[-1] == (model, "Explain tides")
        before = len(calls)
        for data in ({"target": "claude", "text": "Hello"}, {"text": "claude: Hello"}):
            result = request(rt, "POST", "/api/command", {**data, "channel": "text"})[1]
            assert "reserved for Owner's Project App" in result["reply"]
        request(rt, "POST", "/api/control/kill", {})
        result = request(
            rt,
            "POST",
            "/api/command",
            {
                "text": "Explain tides",
                "channel": "text",
                "target": "ollama",
            },
        )[1]
        assert "Kill Switch is active" in result["reply"]
        assert len(calls) == before


def test_discovery_and_chat_transport(tmp_path, monkeypatch):
    monkeypatch.setattr("hub.command_center.shutil.which", lambda binary: None)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    for relative, binary in (
        (".local/bin/codex.cmd", "codex"),
        (".grok/bin/grok.exe", "grok"),
    ):
        path = tmp_path / relative
        path.parent.mkdir(parents=True)
        path.touch()
        assert resolve_cli(binary) == str(path)
    assert pick_chat_model(["embed:latest", "qwen3.5:9b", "qwen3:8b"]) == "qwen3:8b"
    assert pick_chat_model(["embed:latest"]) is None
    with serve(tmp_path / "runtime") as handle:
        center = handle.runtime.command_center
        assert center.ollama_models() == list(
            dict.fromkeys(
                model for node in handle.runtime.pool.nodes for model in node.models
            )
        )
        center._models_cache = (0, [])
        calls = []

        def http(req, timeout):
            calls.append((req, timeout))
            if isinstance(req, str):
                return io.BytesIO(b'{"models":[{"name":"qwen3:8b"}]}')
            return io.BytesIO(b'{"message":{"content":"<think>hidden</think>Hi"}}')

        monkeypatch.setattr("hub.command_center.urlopen", http)
        monkeypatch.setattr(handle.runtime.scheduler, "permits", lambda **kw: True)
        assert center.ollama_models() == ["qwen3:8b"]
        assert center.ollama_models() == ["qwen3:8b"]
        assert calls == [("http://127.0.0.1:11434/api/tags", 1.5)]
        monkeypatch.setattr("hub.command_center.resolve_cli", resolve_cli)
        council = {item["name"]: item for item in center.snapshot()["council"]}
        assert council["Codex CLI"]["status"] == "Available"
        assert council["Grok CLI"]["status"] == "Available"
        assert council["Local Ollama"]["status"] == "Ready"
        assert council["Local Ollama"]["model_count"] == 1
        assert center.ask_ollama("Hello", center.summary(), []) == ("Hi", "qwen3:8b")
        req, timeout = calls[-1]
        assert req.full_url.endswith("/api/chat") and timeout == 60
        body = json.loads(req.data)
        assert body["think"] is False and body["stream"] is False
        assert body["messages"][-1]["content"] == "Hello"
        assert body["options"]["num_predict"] == 340


def test_cli_transport_and_secret_reply(tmp_path, monkeypatch):
    with serve(tmp_path) as handle:
        center = handle.runtime.command_center
        monkeypatch.setattr(
            "hub.command_center.resolve_cli", lambda binary: binary + ".exe"
        )
        calls = []

        def run(args, prompt, directory, timeout):
            calls.append(
                (args, {"timeout": timeout, "cwd": directory, "stdin": prompt})
            )
            if args[0] == "codex.exe":
                Path(args[args.index("-o") + 1]).write_text(
                    "Codex answer", encoding="utf-8"
                )
            return "Grok answer"

        monkeypatch.setattr("hub.command_center.run_cli", run)
        assert center.ask_grok_cli("Hello") == ("Grok answer", "Grok CLI")
        assert calls[-1][0][-2:] == ["--output-format", "plain"]
        assert calls[-1][1]["timeout"] == 45
        assert center.ask_codex_cli("Hello") == ("Codex answer", "Codex CLI")
        assert calls[-1][0][1:4] == ["exec", "-s", "read-only"]
        assert calls[-1][1]["timeout"] == 60
        monkeypatch.setattr(
            center,
            "ask_grok_cli",
            lambda prompt: (handle.runtime.private_code, "Grok CLI"),
        )
        result = center.command({"text": "Hello", "channel": "text", "target": "grok"})
        assert handle.runtime.private_code not in json.dumps(result)
        assert "unavailable" in result["reply"]


def test_cloud_cli_permission_and_classification(tmp_path, monkeypatch):
    calls = []

    def answer(self, prompt):
        calls.append(prompt)
        return "Public answer fixture", "Cloud fixture"

    for provider in ("grok", "codex", "gemini"):
        monkeypatch.setattr(CommandCenter, f"ask_{provider}_cli", answer)
    monkeypatch.setenv("JARVIS_CLOUD_CLI_ALLOWED", "grok,codex,gemini")
    with serve(tmp_path) as handle:
        rt = handle.runtime
        for provider in ("grok", "codex", "gemini"):
            for prompt in (
                "my account balance",
                "vault contents",
                "password: example",
                "Bearer example",
            ):
                result = request(
                    rt,
                    "POST",
                    "/api/command",
                    {
                        "text": prompt,
                        "channel": "text",
                        "target": provider,
                    },
                )[1]
                assert "stayed local" in result["reply"]
            assert not calls
        monkeypatch.setenv("JARVIS_CLOUD_CLI_ALLOWED", "grok,unknown")
        for provider in ("codex", "gemini"):
            result = request(
                rt,
                "POST",
                "/api/command",
                {
                    "text": "Explain tides",
                    "channel": "text",
                    "target": provider,
                },
            )[1]
            assert "disabled" in result["reply"]
        assert not calls
        result = request(
            rt,
            "POST",
            "/api/command",
            {
                "text": "Explain tides",
                "channel": "text",
                "target": "grok",
            },
        )[1]
        assert result["reply"] == "Public answer fixture"
        assert calls == ["Explain tides"]


def test_cloud_cli_denied_by_default_and_zero_width_bypass(tmp_path, monkeypatch):
    calls = []

    def answer(self, prompt):
        calls.append(prompt)
        return "Public answer fixture", "Cloud fixture"

    for provider in ("grok", "codex", "gemini"):
        monkeypatch.setattr(CommandCenter, f"ask_{provider}_cli", answer)
    with serve(tmp_path) as handle:
        rt = handle.runtime
        for configured in (None, "", "   "):
            if configured is None:
                monkeypatch.delenv("JARVIS_CLOUD_CLI_ALLOWED", raising=False)
            else:
                monkeypatch.setenv("JARVIS_CLOUD_CLI_ALLOWED", configured)
            for provider in ("grok", "codex", "gemini"):
                result = request(
                    rt,
                    "POST",
                    "/api/command",
                    {"text": "Explain tides", "channel": "text", "target": provider},
                )[1]
                assert "disabled" in result["reply"]
        assert not calls
        monkeypatch.setenv("JARVIS_CLOUD_CLI_ALLOWED", "grok,codex,gemini")
        for prompt in (
            "v\u200bault contents",
            "pass\u200dword: example",
            "my account\u200c balance",
            "owner\u2060_code please",
        ):
            result = request(
                rt,
                "POST",
                "/api/command",
                {"text": prompt, "channel": "text", "target": "grok"},
            )[1]
            assert "stayed local" in result["reply"], prompt
        assert not calls
