"""Scheduler, loopback runtime controls, private financials, doctor, and showcase."""

from base64 import b64encode
from contextlib import contextmanager
from hashlib import sha256
from http.client import HTTPConnection
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import threading
import pytest

from hub.briefing import Briefing
from hub.contracts import Tier
from hub.control.gate import ControlDenied, DesktopGate
from hub.dispatcher import Dispatcher
from hub.errors import IntegrationUnavailable
from hub.media import Pipeline
from hub.orchestrator.schemas import encode
from hub.providers import Router
from hub.providers.local_runner import (
    HardwareTelemetry,
    LocalOllamaRunner,
    RunnerSafetyError,
    evaluate_hardware_safety,
)
from hub.providers.node_pool import NodePool
from hub.resources import ResourceGuard, Sample
from hub.runtime import RuntimeServer
from hub.scheduler import LocalScheduler
from hub.security.approvals import ApprovalDenied
from hub.security.gateway import EmergencyStopped, Gateway
from hub.stage1a import Hub
from hub.storage import Store
from hub.usage import Usage, Limit
from modules.revenue.ledger import Ledger
from scripts.build_showcase import build_showcase
from scripts.jarvis_doctor import doctor, render_text
from test_stage7_runner_and_safety import desk_pool
from test_stage4a_media import payload


REPO = Path(__file__).resolve().parents[1]
SETTINGS = REPO / "config" / "jarvis.toml"


def _cool_hardware():
    """Deterministic safe telemetry so scheduler tests do not depend on a host GPU."""
    return HardwareTelemetry(45.0, 512, 6144, 32.0)


def _open(path):
    book = LocalScheduler(path, safety_probe=_cool_hardware)
    return book


def test_scheduler_runs_retries_cooldown_and_safety(tmp_path):
    path = tmp_path / "scheduler.sqlite"
    sched = _open(path)
    try:
        check = sqlite3.connect(path)
        try:
            mode = check.execute("PRAGMA journal_mode").fetchone()[0]
            names = {
                row[0]
                for row in check.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
        finally:
            check.close()
        assert mode == "wal"
        assert "local_scheduler_job" in names
        with pytest.raises(ValueError):
            sched.enqueue("tick", {}, weight="huge")

        ran = []

        def succeed(job):
            ran.append(job["name"])
            return {"name": job["name"]}

        job = sched.enqueue("tick", {"n": 1}, weight="light", max_retries=2)
        assert job["status"] == "pending"
        done = sched.run_next(succeed, now=10)
        assert done["ran"] is True
        assert done["reason"] == "completed"
        assert done["result"] == {"name": "tick"}
        assert ran == ["tick"]
        assert sched.summary()["counts"]["completed"] == 1
        assert sched.run_next(succeed, now=10)["reason"] == "idle"

        attempts = []

        def fail(job):
            attempts.append(job["attempts"])
            raise RuntimeError("again")

        sched.enqueue(
            "batch", {"n": 1}, weight="heavy", cooldown_seconds=0, max_retries=2
        )
        assert sched.run_next(fail, now=20)["reason"] == "retry"
        assert sched.run_next(fail, now=20)["reason"] == "retry"
        final = sched.run_next(fail, now=20)
        assert final["reason"] == "failed"
        assert final["attempts"] == 3
        assert attempts == [0, 1, 2]
        assert sched.summary()["counts"]["failed"] == 1

        cooled = []

        def fail_later(job):
            cooled.append(job["attempts"])
            raise RuntimeError("wait")

        sched.enqueue("retry", {"n": 1}, cooldown_seconds=5, max_retries=2)
        first = sched.run_next(fail_later, now=100)
        assert first["reason"] == "retry"
        assert first["attempts"] == 1
        skipped = sched.run_next(fail_later, now=104)
        assert skipped["ran"] is False
        assert skipped["reason"] == "cooldown"
        assert cooled == [0]
        third = sched.run_next(fail_later, now=105)
        assert third["reason"] == "retry"
        assert third["attempts"] == 2
        assert cooled == [0, 1]
    finally:
        sched.close()
    thermal = _open(tmp_path / "thermal.sqlite")
    try:
        hot = evaluate_hardware_safety(HardwareTelemetry(90.0, 100, 6144, 30.0))
        assert hot.allowed is False
        called = []

        def blocked(job):
            called.append(job["name"])
            return "ran"

        def probe():
            return hot

        deferred = thermal.enqueue("health", {"check": True}, weight="light")
        safety = thermal.run_next(blocked, safety_probe=probe, now=200)
        assert safety["ran"] is False
        assert safety["reason"] == "hard_stop"
        assert safety["safety"]["action"] == "hard_stop"
        assert "gpu_temp_hard_stop" in safety["safety"]["reasons"]
        assert called == []
        assert thermal.summary()["counts"]["deferred"] == 1
        assert (
            thermal.run_next(blocked, safety_probe=probe, now=200)["reason"] == "idle"
        )
        confirm = sqlite3.connect(tmp_path / "thermal.sqlite")
        try:
            row = confirm.execute(
                "SELECT status, defer_reason FROM local_scheduler_job WHERE id=?",
                (deferred["id"],),
            ).fetchone()
        finally:
            confirm.close()
        assert tuple(row) == ("deferred", "hard_stop")
    finally:
        thermal.close()


def test_pause_resume_halt_and_single_flight(tmp_path):
    sched = _open(tmp_path / "control.sqlite")
    try:
        ran = []

        def succeed(job):
            ran.append(job["name"])
            return "ok"

        sched.enqueue("tick", {"n": 1})
        assert sched.pause()["paused"] is True
        assert sched.run_next(succeed, now=1)["reason"] == "paused"
        assert ran == []
        assert sched.summary()["counts"]["pending"] == 1
        resumed = sched.resume()
        assert resumed["paused"] is False
        assert resumed["halted"] is False
        assert sched.run_next(succeed, now=1)["ran"] is True
        assert ran == ["tick"]

        sched.enqueue("one", {"n": 1})
        sched.enqueue("two", {"n": 2})
        summary = sched.halt_all("kill_switch")
        assert summary["halted"] is True
        assert summary["halt_reason"] == "kill_switch"
        assert summary["counts"]["halted"] == 2
        assert summary["max_concurrency"] == 1
        assert sched.run_next(succeed, now=1)["reason"] == "halted"
        cleared = sched.resume()
        assert cleared["halted"] is False
        assert cleared["counts"]["pending"] == 2
        assert sched.run_next(succeed, now=1)["name"] == "one"
        assert sched.run_next(succeed, now=1)["name"] == "two"

        started = threading.Event()
        release = threading.Event()
        names = []

        def block(job):
            names.append(job["name"])
            started.set()
            assert release.wait(5)
            return "done"

        sched.enqueue("left", {"n": 1})
        sched.enqueue("right", {"n": 2})
        holder = {}

        def first():
            holder["value"] = sched.run_next(block, now=5)

        worker = threading.Thread(target=first)
        worker.start()
        assert started.wait(5)
        second = sched.run_next(block, now=5)
        assert second["ran"] is False
        assert second["reason"] == "busy"
        release.set()
        worker.join(5)
        assert worker.is_alive() is False
        assert holder["value"]["ran"] is True
        assert holder["value"]["name"] == "left"
        assert sched.run_next(block, now=5)["name"] == "right"
        assert names == ["left", "right"]
    finally:
        sched.close()


def test_lite_mode_defers_heavy_jobs_until_full_mode(tmp_path):
    sched = _open(tmp_path / "lite.sqlite")
    try:
        ran = []

        def succeed(job):
            ran.append(job["name"])
            return "ok"

        sched.enqueue("batch", {"work": "nightly"}, weight="heavy")
        sched.enqueue("health", {"check": True}, weight="light")
        enabled = sched.set_lite_mode(True)
        assert enabled["lite_mode"] is True
        assert enabled["counts"]["deferred"] == 1
        assert enabled["counts"]["pending"] == 1
        result = sched.run_next(succeed, now=1)
        assert result["ran"] is True
        assert result["name"] == "health"
        assert ran == ["health"]
        sched.enqueue("batch2", {"work": "later"}, weight="heavy")
        deferred = sched.run_next(succeed, now=1)
        assert deferred["ran"] is False
        assert deferred["reason"] == "lite_mode_heavy_deferred"
        assert ran == ["health"]
        restored = sched.set_lite_mode(False)
        assert restored["halted"] is False
        assert restored["lite_mode"] is False
        assert restored["counts"]["deferred"] == 0
        assert restored["counts"]["pending"] == 2
        assert sched.run_next(succeed, now=1)["name"] == "batch"
        assert sched.run_next(succeed, now=1)["name"] == "batch2"
        assert ran == ["health", "batch", "batch2"]
    finally:
        sched.close()


def test_leaving_lite_mode_does_not_clear_a_kill_switch(tmp_path):
    path = tmp_path / "halt.sqlite"
    sched = _open(path)
    try:
        sched.enqueue("batch", {"work": "nightly"}, weight="heavy")
        sched.set_lite_mode(True)
        assert sched.summary()["counts"]["deferred"] == 1
        halted = sched.halt_all("kill_switch")
        assert halted["halted"] is True
        assert halted["counts"]["halted"] == 1
    finally:
        sched.close()
    again = _open(path)
    try:
        assert again.summary()["halted"] is True
        assert again.summary()["halt_reason"] == "kill_switch"
        assert again.run_next(lambda job: "no", now=1)["reason"] == "halted"
        off = again.set_lite_mode(False)
        assert off["lite_mode"] is False
        assert off["halted"] is True
        assert off["halt_reason"] == "kill_switch"
        assert off["counts"]["pending"] == 0
        assert off["counts"]["halted"] == 1
        assert again.run_next(lambda job: "no", now=1)["reason"] == "halted"
    finally:
        again.close()


class Revoker:
    def __init__(self):
        self.calls = []

    def close_capture(self):
        self.calls.append("capture")

    def close_input(self):
        self.calls.append("input")


class Handle:
    def __init__(self, runtime, thread, owner, gate):
        self.runtime = runtime
        self.thread = thread
        self.owner = owner
        self.gate = gate

    def stop(self):
        self.runtime.close()
        self.thread.join(5)
        if self.thread.is_alive():
            raise AssertionError("runtime thread still running")


def start(tmp_path):
    owner = object()
    hub = Hub(
        tmp_path / "runtime.db",
        SETTINGS,
        gateway_options={"owner_authority": owner, "clock": lambda: 1000},
    )
    briefing = Briefing(hub, SETTINGS)
    gate = DesktopGate(hub.gateway, Revoker())
    ledger = Ledger(hub.gateway)
    pool = NodePool(health_probe=lambda _node: True)
    runtime = RuntimeServer(
        hub,
        briefing,
        gate,
        ledger,
        pool,
        authority=owner,
        owner_code="stage7-local-owner-fixture-0123456789abcdef",
        repo_root=REPO,
    )
    thread = threading.Thread(target=runtime.serve, name="stage7-runtime", daemon=True)
    thread.start()
    return Handle(runtime, thread, owner, gate)


@contextmanager
def serve(tmp_path):
    handle = start(tmp_path)
    try:
        yield handle
    finally:
        handle.stop()


def http_request(
    runtime,
    method,
    path,
    *,
    auth=True,
    host=None,
    csrf=None,
    payload=None,
    headers=None,
):
    conn = HTTPConnection("127.0.0.1", runtime.server.server_port, timeout=5)
    request_headers = {} if headers is None else dict(headers)
    if host is not None:
        request_headers["Host"] = host
    if auth is True:
        token = b64encode(("owner:" + runtime.owner_code).encode()).decode()
        request_headers["Authorization"] = "Basic " + token
    elif isinstance(auth, str):
        request_headers["Authorization"] = auth
    body = None
    if csrf is not None:
        request_headers["X-CSRF-Token"] = csrf
    if payload is not None:
        body = encode(payload).encode("utf-8")
        request_headers["Content-Type"] = "application/json"
    conn.request(method, path, body=body, headers=request_headers)
    response = conn.getresponse()
    raw = response.read()
    conn.close()
    return response, raw


def test_runner_status_requires_owner_and_loopback_host(tmp_path):
    with serve(tmp_path) as handle:
        runtime = handle.runtime
        missing, _raw = http_request(runtime, "GET", "/api/runner/status", auth=False)
        assert missing.status == 401
        host = "localhost:" + str(runtime.server.server_port)
        denied, body = http_request(runtime, "GET", "/api/runner/status", host=host)
        assert denied.status == 403
        assert json.loads(body)["error"] == "forbidden"
        ok, raw = http_request(runtime, "GET", "/api/runner/status")
        assert ok.status == 200
        assert ok.getheader("Cache-Control") == "no-store"
        status = json.loads(raw)
        text = raw.decode("utf-8")
        assert status["lite_mode"] is False
        assert status["zero_api_keys_required"] is True
        assert status["runner"]["single_flight_max"] == 1
        assert status["runner"]["clean_desk_profile"]["gpu_vram_mib"] == 6144
        assert status["runner"]["lite_mode_profile"]["max_model_billions"] == 8.0
        assert status["scheduler"]["max_concurrency"] == 1
        assert status["scheduler"]["lite_mode"] is False
        assert runtime.private_code not in text
        assert runtime.owner_code not in text
        assert runtime.csrf not in text
        assert "total_cents" not in text
        assert "debt" not in text.casefold()


def test_scheduler_pause_resume_and_lite_mode_require_csrf(tmp_path):
    with serve(tmp_path) as handle:
        runtime = handle.runtime
        runtime.scheduler.enqueue("tick", {"n": 1}, weight="light")
        runtime.scheduler.enqueue("batch", {"work": "nightly"}, weight="heavy")
        missing, _raw = http_request(runtime, "POST", "/api/scheduler/pause")
        assert missing.status == 403
        assert runtime.scheduler.summary()["paused"] is False
        bad, _raw = http_request(
            runtime, "POST", "/api/scheduler/pause", csrf="not-the-token"
        )
        assert bad.status == 403
        paused, raw = http_request(
            runtime, "POST", "/api/scheduler/pause", csrf=runtime.csrf
        )
        assert paused.status == 200
        assert json.loads(raw)["paused"] is True
        assert runtime.scheduler.run_next(lambda job: "no", now=1)["reason"] == "paused"
        resumed, raw = http_request(
            runtime,
            "POST",
            "/api/scheduler/resume",
            payload={"csrf": runtime.csrf},
        )
        assert resumed.status == 200
        assert json.loads(raw)["paused"] is False

        denied, _raw = http_request(runtime, "POST", "/api/mode/lite")
        assert denied.status == 403
        assert runtime.runner.lite_mode is False
        enabled, raw = http_request(
            runtime, "POST", "/api/mode/lite", csrf=runtime.csrf
        )
        assert enabled.status == 200
        body = json.loads(raw)
        assert body["lite_mode"] is True
        assert runtime.runner.lite_mode is True
        assert runtime.scheduler.lite_mode is True
        assert runtime.scheduler.summary()["counts"]["deferred"] == 1
        view, raw = http_request(runtime, "GET", "/api/runner/status")
        assert json.loads(raw)["lite_mode"] is True
        assert view.status == 200
        restored, raw = http_request(
            runtime, "POST", "/api/mode/full", csrf=runtime.csrf
        )
        assert restored.status == 200
        full = json.loads(raw)
        assert full["lite_mode"] is False
        assert full["kill_switch_active"] is False
        assert runtime.runner.lite_mode is False
        assert runtime.scheduler.lite_mode is False
        assert runtime.scheduler.summary()["counts"]["pending"] == 2


def test_kill_switch_halts_scheduler_and_outranks_full_mode(tmp_path):
    with serve(tmp_path) as handle:
        runtime = handle.runtime
        runtime.scheduler.enqueue("batch", {"work": "nightly"}, weight="heavy")
        runtime.gate.on(handle.owner)
        runtime.gate.create_session(handle.owner, "desktop")
        enabled, _raw = http_request(
            runtime, "POST", "/api/mode/lite", csrf=runtime.csrf
        )
        assert enabled.status == 200
        killed, raw = http_request(
            runtime, "POST", "/api/control/kill", csrf=runtime.csrf
        )
        assert killed.status == 200
        body = json.loads(raw)
        assert body["killed"] is True
        assert body["scheduler"]["halted"] is True
        assert body["scheduler"]["halt_reason"] == "kill_switch"
        assert runtime.scheduler.summary()["halted"] is True
        assert runtime.scheduler.run_next(lambda job: "no", now=1)["reason"] == "halted"
        restored, raw = http_request(
            runtime, "POST", "/api/mode/full", csrf=runtime.csrf
        )
        assert restored.status == 200
        full = json.loads(raw)
        assert full["lite_mode"] is False
        assert full["kill_switch_active"] is True
        assert full["scheduler"]["halted"] is True
        assert runtime.runner.lite_mode is False
        assert runtime.scheduler.summary()["halted"] is True
        assert runtime.scheduler.summary()["halt_reason"] == "kill_switch"
        assert runtime.scheduler.summary()["counts"]["pending"] == 0
        assert runtime.scheduler.run_next(lambda job: "no", now=1)["reason"] == "halted"


def test_private_financials_stay_locked_on_public_status(tmp_path):
    with serve(tmp_path) as handle:
        runtime = handle.runtime
        client = runtime.ledger.register_client(
            handle.owner, "Stage Seven Client", "active"
        )
        runtime.ledger.record(
            handle.owner,
            client,
            "collected",
            100000,
            sha256(b"stage7-payment").hexdigest(),
        )
        response, raw = http_request(runtime, "GET", "/api/status")
        assert response.status == 200
        assert response.getheader("Cache-Control") == "no-store"
        status = json.loads(raw)
        text = raw.decode("utf-8")
        assert "revenue" not in status
        assert status["financials"] == {"private": True, "unlocked": False}
        for banned in (
            "100000",
            "total_cents",
            "debt_cents",
            "reserve_cents",
            "upgrade_cents",
            "threshold_cents",
            "reinvestment",
            "payoff",
        ):
            assert banned not in text
        assert "debt" not in text.casefold()
        assert "Stage Seven Client" not in text
        assert runtime.private_code not in text

        missing_auth, _raw = http_request(
            runtime, "GET", "/api/private/financials", auth=False
        )
        assert missing_auth.status == 401
        locked, locked_raw = http_request(runtime, "GET", "/api/private/financials")
        assert locked.status == 403
        assert locked.getheader("Cache-Control") == "no-store"
        assert json.loads(locked_raw) == {
            "error": "private_financials_locked",
            "private": True,
            "unlocked": False,
        }
        wrong, wrong_raw = http_request(
            runtime,
            "GET",
            "/api/private/financials",
            headers={"X-Jarvis-Private-Code": "not-the-private-code"},
        )
        assert wrong.status == 403
        assert wrong.getheader("Cache-Control") == "no-store"
        assert json.loads(wrong_raw)["error"] == "private_financials_locked"
        assert runtime.private_code not in wrong_raw.decode("utf-8")
        opened, opened_raw = http_request(
            runtime,
            "GET",
            "/api/private/financials",
            headers={"X-Jarvis-Private-Code": runtime.private_code},
        )
        assert opened.status == 200
        assert opened.getheader("Cache-Control") == "no-store"
        body = json.loads(opened_raw)
        assert body["private"] is True
        assert body["unlocked"] is True
        assert body["financials"]["total_cents"] == 100000
        assert body["financials"]["entry_count"] == 1
        assert body["financials"]["reinvestment_unlocked"] is True
        assert runtime.private_code not in opened_raw.decode("utf-8")
        assert "Stage Seven Client" not in opened_raw.decode("utf-8")


def test_doctor_reports_vram_safety_profile_without_api_keys():
    report = doctor(REPO)
    safety = report["vram_safety_profile"]
    assert (
        safety["clean_desk_profile"]["recommended_env"]["OLLAMA_MAX_LOADED_MODELS"]
        == "1"
    )
    assert safety["max_loaded_models"] == 1
    assert safety["num_parallel"] == 1
    assert safety["flash_attention"] == 1
    assert safety["kv_cache_type"] == "q8_0"
    assert safety["keep_alive"] == "5m"
    assert safety["default_num_ctx"] == 4096
    assert safety["throttle_temp_c"] == 80.0
    assert safety["hard_stop_temp_c"] == 85.0
    assert safety["vram_ceiling_mib"] == 6144
    assert report["lite_mode_supported"] is True
    assert report["ready_local_first"] is True
    assert report["zero_api_keys_required"] is True
    text = render_text(report)
    assert "vram_safety_profile: ceiling_mib=6144" in text
    assert "throttle_temp_c=80.0" in text
    assert "hard_stop_temp_c=85.0" in text
    assert "max_loaded_models=1" in text
    assert "num_parallel=1" in text
    assert "flash_attention=1" in text
    assert "kv_cache_type=q8_0" in text
    assert "keep_alive=5m" in text
    assert "default_num_ctx=4096" in text
    assert "lite_mode_supported: true" in text
    assert "ready_local_first: true" in text
    assert "zero_api_keys_required: true" in text


def test_showcase_bundle_has_no_debt_or_dollar_amounts(tmp_path):
    output = tmp_path / "showcase"
    build_showcase(REPO, output)
    blob = "\n".join(
        path.read_text(encoding="utf-8") for path in output.rglob("*") if path.is_file()
    )
    lowered = blob.casefold()
    assert "debt" not in lowered
    assert "payoff" not in lowered
    assert "total_cents" not in lowered
    assert "reserve_cents" not in lowered
    assert "upgrade_cents" not in lowered
    assert "$" not in blob
    assert re.search(r"\b\d+\s+dollars\b", lowered) is None


# Stage 9 safety unification regressions.
def cool():
    return HardwareTelemetry(55, 512, 6144, 32)


def broken_probe():
    raise OSError("fixture unavailable")


@pytest.mark.parametrize(
    "sample",
    [
        HardwareTelemetry(None, 512, 6144, 32),
        HardwareTelemetry(55, None, 6144, 32),
        HardwareTelemetry(55, 512, None, 32),
    ],
)
def test_missing_gpu_reading_is_unsafe(sample):
    decision = evaluate_hardware_safety(sample)
    assert not decision.allowed
    assert decision.action == "hard_stop"


@pytest.mark.parametrize(
    "probe", [broken_probe, lambda: None, lambda: {"allowed": True}]
)
def test_runner_bad_probe_denies_before_transport(probe):
    calls = []
    runner = LocalOllamaRunner(
        pool=desk_pool(),
        telemetry_probe=probe,
        http_transport=lambda *args: calls.append(args),
    )
    with pytest.raises(RunnerSafetyError):
        runner.run_generate("qwen2.5:7b", "fixture")
    assert calls == []
    assert runner.status()["safety_decision"]["action"] == "hard_stop"


@pytest.mark.parametrize(
    "probe", [broken_probe, lambda: None, lambda: HardwareTelemetry(55, None, 6144, 32)]
)
def test_scheduler_defers_unsafe_and_recovers(tmp_path, probe):
    scheduler = LocalScheduler(tmp_path / "queue.db", safety_probe=probe)
    try:
        scheduler.enqueue("heavy", {}, weight="heavy")
        calls = []
        result = scheduler.run_next(calls.append)
        assert result["reason"] == "hard_stop"
        assert calls == []
        assert scheduler.summary()["counts"]["deferred"] == 1
        assert scheduler.run_next(calls.append, safety_probe=cool)["ran"]
        assert len(calls) == 1
    finally:
        scheduler.close()


@pytest.mark.parametrize("tier", [Tier.PRIVATE, Tier.OPS])
@pytest.mark.parametrize("worker", [False, True])
def test_private_routes_never_call_external(tmp_path, tier, worker):
    usage = Usage(
        Store(tmp_path / "usage.db"),
        {n: Limit(100, 100000, 700000, 1000, 7000) for n in ("gemini", "local_ollama")},
    )
    calls = []

    def external(*args):
        calls.append(args)
        return '{"summary":"external"}', 20

    router = Router(usage, {"gemini": external}, ["gemini"])
    with pytest.raises(IntegrationUnavailable):
        router.call({}, tier, worker=worker)
    router = Router(
        usage,
        {"gemini": external, "local_ollama": lambda *_: ('{"summary":"local"}', 20)},
        ["gemini", "local_ollama"],
    )
    assert router.call({}, tier, worker=worker).provider == "local_ollama"
    assert calls == []


def test_runtime_kill_stops_gateway_and_owner_resume(tmp_path):
    with serve(tmp_path) as handle:
        runtime = handle.runtime
        runtime.gate.on(handle.owner)
        assert runtime.kill()["gateway_stopped"]
        assert runtime.status()["gateway_stopped"]
        with pytest.raises(EmergencyStopped):
            runtime.gateway.checkpoint()
        with pytest.raises(EmergencyStopped):
            runtime.gateway.invoke(
                "fixture", "missing", {}, "jarvis", Tier.PUBLIC, (), ()
            )
        with pytest.raises(ApprovalDenied):
            runtime.gateway.resume(object())
        with pytest.raises(ApprovalDenied):
            runtime.gate.on(object())
        runtime.enable_lite()
        assert runtime.disable_lite()["kill_switch_active"]
        assert runtime.gateway.stopped()
        runtime.gate.on(handle.owner)
        assert runtime.gate.status()["enabled"]
        assert not runtime.status()["gateway_stopped"]
        assert runtime.scheduler.summary()["halted"]
        assert runtime.disable_lite()["kill_switch_active"]
        assert runtime.kill()["gateway_stopped"]
        assert not runtime.resume_scheduler()["gateway_stopped"]
        assert runtime.gateway.checkpoint()
        assert not runtime.gate.status()["enabled"]
        runtime.gateway.stop()
        runtime.scheduler.enqueue("health", {})
        assert (
            runtime.scheduler.run_next(lambda _: pytest.fail("gateway stopped"))[
                "reason"
            ]
            == "gateway_stopped"
        )
        runtime.resume_scheduler()
        assert runtime.scheduler.run_next(lambda _: None)["ran"]


def test_dispatcher_governor_lite_pause_halt_and_single_flight(tmp_path):
    store = Store(tmp_path / "queue.db")
    sample = [cool()]
    scheduler = LocalScheduler(store.path, safety_probe=lambda: sample[0])
    try:
        guard = ResourceGuard(lambda: Sample(55, 40, 6144))
        dispatcher = Dispatcher(store, guard, governor=scheduler)
        dispatcher.enqueue("media", "LOCAL", {}, heavy=True)
        scheduler.set_lite_mode(True)
        assert dispatcher.claim() is None
        scheduler.set_lite_mode(False)
        scheduler.pause()
        assert dispatcher.claim() is None
        scheduler.resume()
        sample[0] = HardwareTelemetry(None, 512, 6144, 32)
        assert dispatcher.claim() is None
        sample[0] = cool()
        lease = dispatcher.claim()
        assert lease is not None
        scheduler.enqueue("heavy", {}, weight="heavy")
        assert scheduler.run_next(lambda _: None)["reason"] == "busy"
        scheduler.halt_all()
        assert not dispatcher.heartbeat(lease)
        dispatcher.pause(lease, lambda *_: True)
        assert dispatcher.claim() is None
        scheduler.resume()
        assert scheduler.run_next(lambda _: None)["ran"]
        assert Dispatcher(store, guard).claim() is None
    finally:
        scheduler.close()


def test_legacy_dispatch_uses_resource_guard_without_scheduler_state(
    tmp_path, monkeypatch
):
    from hub.providers import local_runner

    store = Store(tmp_path / "legacy.db")
    sample = [Sample(85, 40)]
    guard = ResourceGuard(lambda: sample[0])
    dispatcher = Dispatcher(store, guard)
    dispatcher.enqueue("heavy", "LOCAL", {}, heavy=True)
    monkeypatch.setattr(
        local_runner,
        "probe_hardware_telemetry",
        lambda: pytest.fail("legacy guard must not probe Stage 7 hardware"),
    )
    assert dispatcher.claim() is None
    sample[0] = Sample(55, 40)
    lease = dispatcher.claim()
    assert lease is not None
    dispatcher.finish(lease, {})
    dispatcher.enqueue("second", "LOCAL", {}, heavy=True)
    scheduler = LocalScheduler(store.path, safety_probe=cool)
    try:
        assert dispatcher.claim() is None
    finally:
        scheduler.close()


def test_tick_loop_stops_and_respects_controls(tmp_path):
    scheduler = LocalScheduler(tmp_path / "queue.db", safety_probe=cool)
    ran = threading.Event()
    try:
        scheduler.set_lite_mode(True)
        scheduler.enqueue("heavy", {}, weight="heavy")
        scheduler.start(lambda _: ran.set(), interval=0.05)
        assert not ran.wait(0.2)
        assert scheduler.summary()["counts"]["deferred"] == 1
        scheduler.set_lite_mode(False)
        assert ran.wait(2)
        scheduler.stop()
        assert scheduler.summary()["counts"]["completed"] == 1
        ran.clear()
        scheduler.enqueue("light", {})
        assert not ran.wait(0.2)
    finally:
        scheduler.close()


def test_runtime_serve_starts_and_close_stops_scheduler(tmp_path):
    with serve(tmp_path) as handle:
        previous = handle.runtime
        owner = handle.owner
    ran = threading.Event()
    runtime = RuntimeServer(
        previous.hub,
        previous.briefing,
        previous.gate,
        previous.ledger,
        previous.pool,
        authority=owner,
        owner_code="synthetic-owner-fixture-0123456789abcdef",
        scheduler_executor=lambda _: ran.set(),
    )
    worker = threading.Thread(target=runtime.serve, daemon=True)
    worker.start()
    try:
        runtime.scheduler.enqueue("health", {})
        assert ran.wait(3)
    finally:
        runtime.close()
        worker.join(5)
    assert not worker.is_alive()
    assert runtime.scheduler._thread is None
    assert not runtime.scheduler.permits(heavy=True)


def test_media_plan_rechecks_governor_for_existing_lease(tmp_path):
    store = Store(tmp_path / "media.db")
    owner = object()
    gateway = Gateway(store, owner_authority=owner, clock=lambda: 1000)
    sample = [cool()]
    scheduler = LocalScheduler(store.path, safety_probe=lambda: sample[0])
    try:
        dispatcher = Dispatcher(
            store, ResourceGuard(lambda: Sample(55, 40, 6144)), governor=scheduler
        )
        calls = []
        pipeline = Pipeline(gateway, dispatcher, fakes={"ytdlp": calls.append})
        rows = json.loads(
            (Path(__file__).parent / "fixtures/stage4a/rights.json").read_text()
        )
        pipeline.enqueue("media", payload(pipeline, owner, rows[0]))
        lease = dispatcher.claim()
        assert lease is not None
        scheduler.set_lite_mode(True)
        with pytest.raises(ControlDenied):
            pipeline.plan(lease)
        scheduler.set_lite_mode(False)
        sample[0] = HardwareTelemetry(55, None, 6144, 32)
        with pytest.raises(ControlDenied):
            pipeline.plan(lease)
        assert calls == []
        sample[0] = cool()
        assert pipeline.plan(lease)
        assert len(calls) == 1
        dispatcher.pause(lease, lambda *_: True)
    finally:
        scheduler.close()


def test_cross_process_scheduler_lock_recovers_after_owner_exit(tmp_path):
    path = tmp_path / "queue.db"
    child = subprocess.Popen(
        [
            sys.executable,
            "-B",
            "-c",
            "import sys,time; from hub.scheduler import LocalScheduler; s=LocalScheduler(sys.argv[1]); print('ready',flush=True); time.sleep(30)",
            str(path),
        ],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert child.stdout.readline().strip() == "ready"
        with pytest.raises(RuntimeError, match="already running"):
            LocalScheduler(path)
    finally:
        child.terminate()
        child.wait(timeout=5)
        child.stdout.close()
    recovered = LocalScheduler(path)
    try:
        recovered.enqueue("health", {})
        assert recovered.run_next(lambda _: None)["ran"]
    finally:
        recovered.close()
