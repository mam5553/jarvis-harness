"""Local runner safety, single-flight lock, and loopback generate tests."""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from hub.providers.local_runner import (
    HardwareTelemetry,
    LocalOllamaRunner,
    RunnerBusyError,
    RunnerSafetyError,
    clean_desk_profile,
    evaluate_hardware_safety,
    lite_mode_profile,
    post_generate,
    probe_hardware_telemetry,
)
from hub.providers.node_pool import (
    PRIMARY,
    PRIMARY_ROLE,
    SECONDARY,
    SECONDARY_ROLE,
    NodePool,
    NodePoolDenied,
    OllamaNode,
    validate_endpoint,
)


REPO = Path(__file__).resolve().parents[1]


def cool_sample():
    return HardwareTelemetry(42.0, 512, 6144, 32.0, "fixture")


def desk_pool(*nodes, healthy=True):
    if not nodes:
        nodes = (
            OllamaNode(
                PRIMARY, "http://127.0.0.1:11434", PRIMARY_ROLE, 32, 32, (), (), 30
            ),
            OllamaNode(
                SECONDARY, "http://127.0.0.1:11435", SECONDARY_ROLE, 64, 6, (), (), 14
            ),
        )
    return NodePool(nodes, health_probe=lambda _node: healthy)


def test_import_starts_nothing():
    script = (
        "import socket, threading\n"
        "class Guard(socket.socket):\n"
        "    def connect(self, address):\n"
        "        raise RuntimeError('network on import')\n"
        "    def connect_ex(self, address):\n"
        "        raise RuntimeError('network on import')\n"
        "socket.socket = Guard\n"
        "import hub.providers.local_runner\n"
        "import hub.scheduler\n"
        "names = [thread.name for thread in threading.enumerate()]\n"
        "assert names == ['MainThread'], names\n"
        "print('quiet')\n"
    )
    result = subprocess.run(
        [sys.executable, "-B", "-c", script],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "quiet"


def test_clean_desk_and_lite_profiles():
    desk = clean_desk_profile()
    assert desk == {
        "gpu_vram_mib": 6144,
        "safe_vram_ceiling_mib": 5500,
        "system_ram_gb": 64,
        "min_free_ram_gb": 4.0,
        "throttle_temp_c": 80.0,
        "hard_stop_temp_c": 85.0,
        "default_num_ctx": 4096,
        "max_num_ctx": 8192,
        "recommended_env": {
            "OLLAMA_MAX_LOADED_MODELS": "1",
            "OLLAMA_NUM_PARALLEL": "1",
            "OLLAMA_FLASH_ATTENTION": "1",
            "OLLAMA_KV_CACHE_TYPE": "q8_0",
            "OLLAMA_KEEP_ALIVE": "5m",
        },
    }
    lite = lite_mode_profile()
    assert lite == {
        "mode": "lite",
        "single_local_node_only": True,
        "max_model_billions": 8.0,
        "safe_vram_ceiling_mib": 3584,
        "min_free_ram_gb": 12.0,
        "throttle_temp_c": 75.0,
        "hard_stop_temp_c": 82.0,
        "default_num_ctx": 2048,
        "max_num_ctx": 4096,
        "keep_alive": "2m",
    }
    desk["gpu_vram_mib"] = 1
    desk["recommended_env"]["OLLAMA_KEEP_ALIVE"] = "0"
    assert clean_desk_profile()["gpu_vram_mib"] == 6144
    assert clean_desk_profile()["recommended_env"]["OLLAMA_KEEP_ALIVE"] == "5m"
    lite["max_num_ctx"] = 1
    assert lite_mode_profile()["max_num_ctx"] == 4096


def test_hardware_safety_allow_throttle_and_hard_stop():
    allowed = evaluate_hardware_safety(HardwareTelemetry(79.9, 5499, 6144, 4.0))
    assert allowed.allowed is True
    assert allowed.action == "allow"
    assert allowed.reasons == ()
    assert not evaluate_hardware_safety(
        HardwareTelemetry(None, None, None, None)
    ).allowed

    warm = evaluate_hardware_safety(HardwareTelemetry(80.0, 1000, 6144, 20.0))
    assert warm.allowed is False
    assert warm.action == "throttle"
    assert "gpu_temp_throttle" in warm.reasons
    assert "gpu_temp_hard_stop" not in warm.reasons
    body = warm.to_dict()
    json.dumps(body)
    assert body["telemetry"]["gpu_temp_c"] == 80.0
    assert body["reasons"] == ["gpu_temp_throttle"]

    hot = evaluate_hardware_safety(HardwareTelemetry(85.0, 1000, 6144, 20.0))
    assert hot.allowed is False
    assert hot.action == "hard_stop"
    assert "gpu_temp_hard_stop" in hot.reasons
    assert "gpu_temp_throttle" not in hot.reasons

    ceiling = evaluate_hardware_safety(HardwareTelemetry(70.0, 5500, 6144, 20.0))
    assert ceiling.action == "throttle"
    assert "vram_ceiling" in ceiling.reasons
    full = evaluate_hardware_safety(HardwareTelemetry(70.0, 6144, 6144, 20.0))
    assert full.action == "hard_stop"
    assert "vram_ceiling" in full.reasons

    low_ram = evaluate_hardware_safety(HardwareTelemetry(70.0, 1000, 6144, 3.99))
    assert low_ram.allowed is False
    assert low_ram.action == "throttle"
    assert "ram_headroom_low" in low_ram.reasons
    assert evaluate_hardware_safety(HardwareTelemetry(70.0, 1000, 6144, 4.0)).allowed


def test_probe_returns_telemetry_without_raising():
    sample = probe_hardware_telemetry()
    assert type(sample) is HardwareTelemetry
    assert sample.source
    assert sample.gpu_temp_c is None or type(sample.gpu_temp_c) is float
    assert sample.free_ram_gb is None or type(sample.free_ram_gb) is float
    assert sample.vram_used_mib is None or type(sample.vram_used_mib) is int
    assert sample.vram_total_mib is None or type(sample.vram_total_mib) is int
    if sys.platform == "win32":
        assert sample.free_ram_gb is not None
        assert sample.free_ram_gb > 0


def test_single_flight_rejects_the_second_caller():
    started = threading.Event()
    release = threading.Event()
    calls = []

    def transport(url, payload, timeout):
        calls.append(url)
        started.set()
        assert release.wait(5)
        return {"response": "ok"}

    runner = LocalOllamaRunner(
        pool=desk_pool(),
        telemetry_probe=cool_sample,
        http_transport=transport,
    )
    holder = {}

    def first():
        try:
            holder["value"] = runner.run_generate("llama3:8b", "hold")
        except Exception as exc:
            holder["error"] = exc

    worker = threading.Thread(target=first)
    worker.start()
    assert started.wait(5)
    with pytest.raises(RunnerBusyError):
        runner.run_generate("llama3:8b", "overlap")
    assert runner.active_inferences == 1
    assert runner.status()["counters"]["total_blocked_busy"] == 1
    release.set()
    worker.join(5)
    assert worker.is_alive() is False
    assert holder["value"]["response"] == "ok"
    assert "error" not in holder
    follow = runner.run_generate("llama3:8b", "after")
    assert follow["response"] == "ok"
    assert runner.status()["counters"]["total_completed"] == 2
    assert runner.status()["active_inferences"] == 0
    assert len(calls) == 2


class _OllamaHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        return

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        self.server.requests.append(
            {
                "path": self.path,
                "body": json.loads(raw.decode("utf-8")),
                "headers": {
                    key.casefold(): value for key, value in self.headers.items()
                },
            }
        )
        payload = json.dumps({"response": "local", "done": True}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)


@contextmanager
def ollama_stub():
    server = HTTPServer(("127.0.0.1", 0), _OllamaHandler)
    server.requests = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        thread.join(5)
        server.server_close()


def test_loopback_generate_bounds_context_and_rejects_remote_models():
    with ollama_stub() as server:
        port = server.server_address[1]
        node = OllamaNode(
            SECONDARY,
            f"http://127.0.0.1:{port}",
            SECONDARY_ROLE,
            64,
            6,
        )
        runner = LocalOllamaRunner(
            pool=desk_pool(node),
            telemetry_probe=cool_sample,
        )
        first = runner.run_generate("llama3:8b", "hello local", num_ctx=3000)
        assert first["response"] == "local"
        captured = server.requests[-1]
        assert captured["path"] == "/api/generate"
        assert set(captured["body"]) == {
            "model",
            "prompt",
            "stream",
            "keep_alive",
            "options",
        }
        assert captured["body"]["stream"] is False
        assert captured["body"]["keep_alive"] == "5m"
        assert captured["body"]["options"] == {"num_ctx": 3000}
        names = set(captured["headers"])
        assert "authorization" not in names
        assert not any("api" in name and "key" in name for name in names)
        runner.run_generate("llama3:8b", "wide")
        assert server.requests[-1]["body"]["options"]["num_ctx"] == 4096
        runner.run_generate("llama3:8b", "wider", num_ctx=9000)
        assert server.requests[-1]["body"]["options"]["num_ctx"] == 8192
        before = len(server.requests)
        with pytest.raises(NodePoolDenied):
            runner.run_generate("deepseek-r1:7b", "no")
        assert len(server.requests) == before
        with pytest.raises(ValueError):
            validate_endpoint("http://8.8.8.8:11434")
        with pytest.raises(ValueError):
            validate_endpoint("http://example.com:11434")
        with pytest.raises(ValueError):
            post_generate(
                "http://203.0.113.10:11434",
                {"model": "llama3:8b", "prompt": "no"},
                1.0,
            )
        with pytest.raises(ValueError):
            OllamaNode("public-node", "http://1.2.3.4:11434", SECONDARY_ROLE, 64, 6)
        assert len(server.requests) == before


def test_lite_mode_uses_one_local_node_and_restores_the_pool(monkeypatch):
    calls = []
    state = {"sample": cool_sample()}

    def transport(url, payload, timeout):
        calls.append((url, payload))
        return {"response": "ok", "model": payload["model"]}

    def probe():
        return state["sample"]

    runner = LocalOllamaRunner(
        pool=desk_pool(),
        telemetry_probe=probe,
        http_transport=transport,
    )
    turned = runner.set_lite_mode(True)
    assert turned["lite_mode"] is True
    assert turned["active_profile"] == lite_mode_profile()
    small = runner.run_generate("llama3:8b", "share", task_kind="heavy")
    assert small["model"] == "llama3:8b"
    assert calls[0][0] == "http://127.0.0.1:11435"
    assert calls[0][1]["keep_alive"] == "2m"
    assert calls[0][1]["options"]["num_ctx"] == 2048
    runner.run_generate("llama3:8b", "clamped", num_ctx=8000)
    assert calls[1][1]["options"]["num_ctx"] == 4096
    with pytest.raises(RunnerSafetyError) as heavy:
        runner.run_generate("qwen2.5:32b", "too big")
    assert heavy.value.reason == "lite_mode_model_too_large"
    assert len(calls) == 2
    state["sample"] = HardwareTelemetry(76.0, 100, 6144, 32.0)
    with pytest.raises(RunnerSafetyError) as warm:
        runner.run_generate("llama3:8b", "warm")
    assert warm.value.decision.action == "throttle"
    assert "gpu_temp_throttle" in warm.value.decision.reasons
    state["sample"] = HardwareTelemetry(40.0, 3600, 6144, 32.0)
    with pytest.raises(RunnerSafetyError) as vram:
        runner.run_generate("llama3:8b", "vram")
    assert "vram_ceiling" in vram.value.decision.reasons
    state["sample"] = HardwareTelemetry(40.0, 100, 6144, 11.0)
    with pytest.raises(RunnerSafetyError) as ram:
        runner.run_generate("llama3:8b", "ram")
    assert "ram_headroom_low" in ram.value.decision.reasons
    assert len(calls) == 2

    state["sample"] = cool_sample()
    restored = runner.set_lite_mode(False)
    assert restored["lite_mode"] is False
    assert restored["active_profile"]["default_num_ctx"] == 4096
    runner.run_generate("llama3:8b", "heavy again", task_kind="heavy")
    assert calls[-1][0] == "http://127.0.0.1:11434"
    assert calls[-1][1]["keep_alive"] == "5m"
    assert calls[-1][1]["options"]["num_ctx"] == 4096
    runner.run_generate("qwen2.5:30b", "primary")
    assert calls[-1][0] == "http://127.0.0.1:11434"
    state["sample"] = HardwareTelemetry(76.0, 3600, 6144, 11.0)
    runner.run_generate("llama3:8b", "full desk still allows")
    assert calls[-1][0] == "http://127.0.0.1:11435"

    lan = OllamaNode(SECONDARY, "http://192.168.1.50:11434", SECONDARY_ROLE, 64, 6)
    lan_calls = []

    def lan_transport(url, payload, timeout):
        lan_calls.append(url)
        return {"response": "lan"}

    lan_runner = LocalOllamaRunner(
        pool=desk_pool(lan),
        telemetry_probe=cool_sample,
        http_transport=lan_transport,
        lite_mode=True,
    )
    with pytest.raises(RunnerSafetyError) as blocked:
        lan_runner.run_generate("llama3:8b", "remote laptop")
    assert blocked.value.reason == "lite_mode_requires_loopback_node"
    assert lan_calls == []
    lan_runner.set_lite_mode(False)
    with pytest.raises(ValueError, match="allowlisted"):
        lan_runner.run_generate("llama3:8b", "lan blocked")
    monkeypatch.setenv("JARVIS_LAN_NODE_ALLOWLIST", "192.168.1.50")
    assert lan_runner.run_generate("llama3:8b", "lan ok")["response"] == "lan"
    assert lan_calls == ["http://192.168.1.50:11434"]


def test_hot_gpu_blocks_before_transport():
    def explode(url, payload, timeout):
        raise AssertionError("request sent")

    runner = LocalOllamaRunner(
        pool=desk_pool(),
        telemetry_probe=lambda: HardwareTelemetry(90.0, 100, 6144, 40.0),
        http_transport=explode,
    )
    with pytest.raises(RunnerSafetyError) as caught:
        runner.run_generate("llama3:8b", "stop")
    assert caught.value.decision.action == "hard_stop"
    assert "gpu_temp_hard_stop" in caught.value.decision.reasons
    status = runner.status()
    json.dumps(status)
    assert status["counters"]["total_blocked_safety"] == 1
    assert status["counters"]["total_completed"] == 0
    assert status["zero_api_keys_required"] is True
    assert status["single_flight_max"] == 1
    assert status["clean_desk_profile"]["gpu_vram_mib"] == 6144
