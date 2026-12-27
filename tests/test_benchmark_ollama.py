import importlib.util
from pathlib import Path

import pytest

from hub.resources import Sample

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "benchmark_ollama.py"


def load():
    spec = importlib.util.spec_from_file_location("benchmark_ollama", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


bench = load()


def cool(temp=60, ram=40, vram=6144):
    return lambda: Sample(temp, ram, vram)


class FakeHttp:
    def __init__(self, models=("qwen:latest",)):
        self.models = models
        self.calls = []

    def __call__(self, base, path, payload=None, timeout=300):
        self.calls.append((base, path, payload))
        if path == "/api/tags":
            return {"models": [{"name": name} for name in self.models]}
        return {
            "eval_count": 100,
            "eval_duration": 2_000_000_000,
            "total_duration": 2_500_000_000,
            "load_duration": 100_000_000,
        }


@pytest.mark.parametrize(
    ("url", "canonical"),
    [
        ("http://127.0.0.1:11434", "http://127.0.0.1:11434"),
        ("http://localhost:11434/", "http://localhost:11434"),
        ("http://127.0.0.1:11434/", "http://127.0.0.1:11434"),
    ],
)
def test_loopback_urls_accepted(url, canonical):
    assert bench.validate_url(url) == canonical


@pytest.mark.parametrize(
    "url",
    [
        "http://192.168.1.5:11434",
        "https://127.0.0.1:11434",
        "http://example.com:11434",
        "http://127.0.0.1:11435",
        "http://127.0.0.1",
        "http://0.0.0.0:11434",
        "http://localhost.evil.com:11434",
        "http://user@127.0.0.1:11434",
        "http://127.0.0.1:11434/api",
        "http://127.0.0.1:11434?x=1",
        "http://127.0.0.1:11434#frag",
        "http://user:pass@127.0.0.1:11434",
        "http://[::1]:11434",
    ],
)
def test_non_loopback_urls_rejected(url):
    http = FakeHttp()
    with pytest.raises(ValueError):
        bench.benchmark(url=url, http=http, sensor=cool(), vram=lambda: 1000)
    assert http.calls == []
    assert bench.main(["--url", url]) == 2


def test_tokens_per_second_and_latency():
    assert bench.tokens_per_second(100, 2_000_000_000) == pytest.approx(50.0)
    assert bench.tokens_per_second(0, 2_000_000_000) is None
    assert bench.tokens_per_second(10, 0) is None
    http = FakeHttp()
    ticks = iter([0, 1, 10, 12.5, 20, 23])
    report = bench.benchmark(
        runs=2, sensor=cool(), http=http, vram=lambda: 4321, clock=lambda: next(ticks)
    )
    assert report["model"] == "qwen:latest"
    assert report["runs"] == 2
    assert report["num_ctx"] == 4096  # 6 GB VRAM profile
    assert report["avg_tokens_per_second"] == pytest.approx(50.0)
    assert report["avg_latency_s"] == pytest.approx(2.5)
    assert report["peak_vram_used_mib"] == 4321
    assert report["peak_gpu_temp_c"] == 60
    generates = [c for c in http.calls if c[1] == "/api/generate"]
    assert len(generates) == 3  # warm-up + 2 measured
    assert [c[2] for c in generates] == [
        {
            "model": "qwen:latest",
            "prompt": bench.DEFAULT_PROMPT,
            "stream": False,
            "options": {"num_ctx": 4096, "num_predict": 128},
        }
    ] * 3
    assert all(c[0] == "http://127.0.0.1:11434" for c in http.calls)


def test_hot_gpu_aborts_before_generate():
    http = FakeHttp()
    with pytest.raises(bench.BenchmarkAbort, match="resource guard paused"):
        bench.benchmark(sensor=cool(temp=79), http=http, vram=lambda: 1)
    assert http.calls == []


@pytest.mark.parametrize(
    ("sample", "message"),
    [
        (Sample(None, 40, 6144), "telemetry unavailable"),
        (Sample(60, None, 6144), "hardware profile unavailable"),
        (Sample(60, 40, None), "hardware profile unavailable"),
        (Sample(float("nan"), 40, 6144), "resource guard paused"),
    ],
)
def test_missing_telemetry_fails_closed(sample, message):
    http = FakeHttp()
    with pytest.raises(bench.BenchmarkAbort, match=message):
        bench.benchmark(sensor=lambda: sample, http=http, vram=lambda: 1)
    assert http.calls == []


def test_heats_up_mid_run_aborts():
    temps = iter([60] * 5 + [81] * 2)
    http = FakeHttp()
    with pytest.raises(bench.BenchmarkAbort, match="resource guard paused"):
        bench.benchmark(
            sensor=lambda: Sample(next(temps), 40, 6144), http=http, vram=lambda: 1
        )
    assert [call[1] for call in http.calls] == ["/api/tags", "/api/generate"]


@pytest.mark.parametrize("threshold", [77, 81, 85])
def test_threshold_range_enforced(threshold):
    with pytest.raises(ValueError):
        bench.benchmark(
            threshold=threshold, sensor=cool(), http=FakeHttp(), vram=lambda: 1
        )
    with pytest.raises(SystemExit) as error:
        bench.main(["--threshold", str(threshold)])
    assert error.value.code == 2


def test_import_makes_no_calls(monkeypatch):
    import socket
    import subprocess
    import urllib.request

    def boom(*args, **kwargs):
        raise AssertionError("network or GPU call on import")

    monkeypatch.setattr(urllib.request, "urlopen", boom)
    monkeypatch.setattr(urllib.request.OpenerDirector, "open", boom)
    monkeypatch.setattr(subprocess, "run", boom)
    monkeypatch.setattr(socket, "socket", boom)
    monkeypatch.setattr(socket, "create_connection", boom)
    load()


def test_write_baseline_markdown(tmp_path, monkeypatch):
    report = bench.benchmark(runs=1, sensor=cool(), http=FakeHttp(), vram=lambda: 4321)
    target = tmp_path / "HARDWARE_BASELINE.md"
    seen = {}

    def spy(**kwargs):
        seen.update(kwargs)
        return report

    monkeypatch.setattr(bench, "benchmark", spy)
    assert (
        bench.main(
            [
                "--write-baseline",
                "--baseline",
                str(target),
                "--runs",
                "1",
                "--url",
                "http://localhost:11434",
            ]
        )
        == 0
    )
    assert seen["runs"] == 1 and seen["url"] == "http://localhost:11434"
    text = target.read_text(encoding="utf-8")
    assert text.startswith("# Hardware Baseline (local Ollama)")
    assert "| Model | qwen:latest |" in text
    assert "| Avg tokens/sec | 50.00 |" in text
    assert "| Avg latency (s) | 2.500 |" in text
    assert "| Peak VRAM used (MiB) | 4321 |" in text
    assert "| Peak GPU temp (C) | 60 |" in text
    assert "GPU" in text
    assert "| Measured runs | 1 |" in text


def test_http_json_refuses_redirect_and_ignores_proxy(monkeypatch):
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from threading import Thread

    paths = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            paths.append(self.path)
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "/target")
                self.end_headers()
            else:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"ok": true}')

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        base = f"http://127.0.0.1:{server.server_port}"
        monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")
        monkeypatch.setenv("no_proxy", "")
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            assert bench.http_json(base, "/api/tags") == {"ok": True}
            with pytest.raises(bench.BenchmarkAbort, match="Ollama redirect refused"):
                bench.http_json(base, "/redirect")
            assert paths == ["/api/tags", "/redirect"]
        finally:
            server.shutdown()
            thread.join()
