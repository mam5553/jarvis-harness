"""Stage 8 regression checks for the actual local runtime and showcase."""

from hashlib import sha256
from base64 import b64encode
from contextlib import contextmanager
from dataclasses import replace
import json
import os
from pathlib import Path
import socket
import sqlite3
import threading
import time
from types import SimpleNamespace

import pytest

from hub.providers.local_runner import (
    HardwareTelemetry,
    LocalOllamaRunner,
    RunnerSafetyError,
    evaluate_hardware_safety,
    post_generate,
)
from hub.scheduler import LocalScheduler
from hub.providers.node_pool import PRIMARY, NodePool, default_local_nodes
from scripts import build_showcase as showcase
from test_stage7_runner_and_safety import desk_pool, ollama_stub
from test_stage7_scheduler_and_api import http_request, serve

REPO = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("control", ["halt", "lite", "pause"])
def test_rapid_control_round_trip_before_dispatch(tmp_path, monkeypatch, control):
    sched = LocalScheduler(tmp_path / "scheduler.db")
    try:
        job = sched.enqueue("batch", {}, weight="heavy")
        original = sched._transaction
        transactions = 0
        effects = []

        @contextmanager
        def transaction():
            nonlocal transactions
            with original():
                yield
            transactions += 1
            if transactions == 2:
                if control == "halt":
                    sched.halt_all()
                    sched.resume()
                elif control == "lite":
                    sched.set_lite_mode(True)
                    sched.set_lite_mode(False)
                else:
                    sched.pause()
                    sched.resume()

        monkeypatch.setattr(sched, "_transaction", transaction)
        assert sched.run_next(effects.append, cool, now=1)["reason"] == "preempted"
        assert effects == []
        assert sched.summary()["counts"]["pending"] == 1
        assert sched.run_next(effects.append, cool, now=2)["ran"]
        assert sched.run_next(effects.append, cool, now=3)["reason"] == "idle"
        assert [item["id"] for item in effects] == [job["id"]]
        assert sched.summary()["counts"]["completed"] == 1
    finally:
        sched.close()


@pytest.mark.parametrize("control", ["halt", "lite"])
def test_admitted_job_is_not_requeued_by_control_round_trip(tmp_path, control):
    sched = LocalScheduler(tmp_path / "scheduler.db")
    try:
        job = sched.enqueue("batch", {}, weight="heavy")
        effects = []

        def executor(item):
            effects.append(item["id"])
            if control == "halt":
                sched.halt_all()
                sched.resume()
            else:
                sched.set_lite_mode(True)
                sched.set_lite_mode(False)

        assert sched.run_next(executor, cool, now=1)["ran"]
        assert sched.run_next(executor, cool, now=2)["reason"] == "idle"
        assert effects == [job["id"]]
        assert sched.summary()["counts"]["completed"] == 1
    finally:
        sched.close()


@pytest.mark.parametrize("unavailable", ["unhealthy", "unsupported"])
def test_lite_transition_rejects_unavailable_secondary(unavailable):
    primary, secondary = default_local_nodes()
    if unavailable == "unsupported":
        secondary = replace(secondary, models=("other:8b",))
    pool = NodePool(
        (primary, secondary),
        health_probe=lambda node: node.name == PRIMARY or unavailable == "unsupported",
    )
    calls = []

    def probe():
        runner.set_lite_mode(True)
        return HardwareTelemetry(40, 100, 6144, 30)

    runner = LocalOllamaRunner(
        pool=pool,
        telemetry_probe=probe,
        http_transport=lambda *args: calls.append(args),
    )
    with pytest.raises(RunnerSafetyError) as caught:
        runner.run_generate("llama3:8b", "fixture", task_kind="heavy")
    assert caught.value.reason == "lite_mode_node_unavailable"
    assert calls == []


def test_combined_status_rechecks_runner_after_scheduler_read(tmp_path, monkeypatch):
    with serve(tmp_path) as handle:
        runtime = handle.runtime
        original = runtime.scheduler.summary

        def summary():
            result = original()
            runtime.runner.set_lite_mode(True)
            return result

        monkeypatch.setattr(runtime.scheduler, "summary", summary)
        response, raw = http_request(runtime, "GET", "/api/runner/status")
        assert response.status == 200
        status = json.loads(raw)
        assert status["lite_mode"] is True
        assert status["runner"]["lite_mode"] is True


@pytest.mark.parametrize("component", ["runner", "scheduler"])
def test_financial_response_rechecks_mode_after_serialization(
    tmp_path, monkeypatch, component
):
    from hub import runtime as runtime_module

    with serve(tmp_path) as handle:
        runtime = handle.runtime
        original = runtime_module.encode

        def encode(payload):
            result = original(payload)
            if payload.get("unlocked") is True:
                getattr(runtime, component).set_lite_mode(True)
            return result

        monkeypatch.setattr(runtime_module, "encode", encode)
        response, raw = http_request(
            runtime,
            "GET",
            "/api/private/financials",
            headers={"X-Jarvis-Private-Code": runtime.private_code},
        )
        assert response.status == 403
        assert json.loads(raw) == {
            "error": "private_financials_locked",
            "private": True,
            "unlocked": False,
        }


@pytest.mark.parametrize(
    ("category", "sample"),
    [
        ("credential-assignment", "refresh-token=synthetic"),
        ("credential-assignment", "Authorization: Bearer synthetic-token"),
        ("phone", "+44 7700 900123"),
        ("phone", "44 7700 900123"),
        ("phone", "447700900123"),
        ("financial-amount", "€ 25"),
        ("financial-amount", "25 EUR"),
        ("financial-amount", "refund_cents: 42"),
        ("ssn", "123-45-6789"),
    ],
)
def test_stage8e_showcase_leak_formats(tmp_path, category, sample):
    (tmp_path / "sample.txt").write_text(sample, encoding="utf-8")
    with pytest.raises(showcase.LeakDetectedError) as caught:
        showcase.scan_for_leaks(tmp_path)
    assert caught.value.category == category


def test_stage8e_showcase_accepts_redactions_and_seven_digit_integer(tmp_path):
    (tmp_path / "sample.txt").write_text(
        'refresh-token=(redacted)\nrefresh-token="(redacted)"\n'
        "Authorization: Bearer (redacted)\ncount: 1234567",
        encoding="utf-8",
    )
    showcase.scan_for_leaks(tmp_path)


@pytest.mark.parametrize("model", ["qwen2.5:30b", "llama3:8b"])
def test_runner_enforces_lite_mode_enabled_during_probe(model):
    calls = []

    def probe():
        runner.set_lite_mode(True)
        return HardwareTelemetry(40, 100, 6144, 30)

    def transport(endpoint, payload, timeout):
        calls.append((endpoint, payload))
        return {"response": "ok"}

    runner = LocalOllamaRunner(
        pool=desk_pool(), telemetry_probe=probe, http_transport=transport
    )
    if model == "qwen2.5:30b":
        with pytest.raises(RunnerSafetyError) as caught:
            runner.run_generate(model, "fixture", num_ctx=8000)
        assert caught.value.reason == "lite_mode_model_too_large"
        assert calls == []
        assert runner.status()["counters"]["total_blocked_safety"] == 1
    else:
        assert runner.run_generate(model, "fixture", num_ctx=8000) == {"response": "ok"}
        assert len(calls) == 1
        endpoint, payload = calls[0]
        assert endpoint == "http://127.0.0.1:11435"
        assert payload["keep_alive"] == "2m"
        assert payload["options"]["num_ctx"] == 4096


@pytest.mark.parametrize("component", ["runner", "scheduler"])
def test_independent_lite_mode_locks_financials(tmp_path, component):
    with serve(tmp_path) as handle:
        runtime = handle.runtime
        getattr(runtime, component).set_lite_mode(True)
        response, raw = http_request(runtime, "GET", "/api/runner/status")
        assert response.status == 200
        status = json.loads(raw)
        assert status["lite_mode"] is True
        assert status["runner"]["lite_mode"] == (component == "runner")
        assert status["scheduler"]["lite_mode"] == (component == "scheduler")
        headers = {"X-Jarvis-Private-Code": runtime.private_code}
        response, raw = http_request(
            runtime, "GET", "/api/private/financials", headers=headers
        )
        assert response.status == 403
        assert json.loads(raw) == {
            "error": "private_financials_locked",
            "private": True,
            "unlocked": False,
        }


def test_safety_deferred_candidates_rotate_even_at_same_time(tmp_path):
    sched = LocalScheduler(tmp_path / "scheduler.db")
    try:
        jobs = [sched.enqueue(name, {}) for name in ("first", "second", "third")]
        ran = []
        for _ in jobs:
            assert not sched.run_next(ran.append, hot, now=1)["ran"]
        assert sched.summary()["counts"]["deferred"] == 3
        denied = [sched.run_next(ran.append, hot, now=1)["job_id"] for _ in jobs]
        assert len(set(denied)) == 3
        assert set(denied) == {job["id"] for job in jobs}
        assert ran == []
        assert sched.run_next(ran.append, cool, now=1)["ran"]
    finally:
        sched.close()


@pytest.mark.parametrize("control", ["pause", "halt", "lite"])
@pytest.mark.parametrize("previously_deferred", [False, True])
def test_controls_changed_after_final_transaction(
    tmp_path, monkeypatch, control, previously_deferred
):
    path = tmp_path / "scheduler.db"
    sched = LocalScheduler(path)
    try:
        job = sched.enqueue("batch", {}, weight="heavy")
        ran = []
        if previously_deferred:
            assert not sched.run_next(ran.append, hot, now=1)["ran"]
        original = sched._transaction
        transactions = 0

        @contextmanager
        def transaction():
            nonlocal transactions
            with original():
                yield
            transactions += 1
            if transactions == 2:
                if control == "pause":
                    sched.pause()
                elif control == "halt":
                    sched.halt_all()
                else:
                    sched.set_lite_mode(True)

        monkeypatch.setattr(sched, "_transaction", transaction)
        result = sched.run_next(ran.append, cool, now=2)
        assert result["reason"] == ("paused" if control == "pause" else "preempted")
        assert ran == []
        sched.resume()
        sched.set_lite_mode(False)
        if previously_deferred:
            assert not sched.run_next(ran.append, now=3)["ran"]
        assert sched.run_next(ran.append, cool, now=4)["ran"]
        assert [item["id"] for item in ran] == [job["id"]]
    finally:
        sched.close()


@pytest.mark.parametrize(
    ("category", "sample"),
    [
        ("credential-assignment", "clientSecret=synthetic"),
        ("credential-assignment", "refreshToken=synthetic"),
        ("credential-assignment", 'clientSecret="redacted-extra"'),
        ("financial-amount", "USD25"),
        ("financial-amount", 'balance_cents: "42"'),
        ("phone", "+44" + "7700" + "900123"),
    ],
)
def test_stage8d_showcase_leaks(tmp_path, category, sample):
    (tmp_path / "sample.txt").write_text(sample, encoding="utf-8")
    with pytest.raises(showcase.LeakDetectedError) as caught:
        showcase.scan_for_leaks(tmp_path)
    assert caught.value.category == category


def test_showcase_accepts_quoted_redacted_placeholders(tmp_path):
    (tmp_path / "sample.txt").write_text(
        "clientSecret=\"redacted\"\nrefreshToken='redacted'\n"
        + json.dumps({"password": "redacted"}),
        encoding="utf-8",
    )
    showcase.scan_for_leaks(tmp_path)


def test_generate_ignores_environment_proxy(monkeypatch):
    with ollama_stub() as target, ollama_stub() as proxy:
        for key in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
            monkeypatch.setenv(key, f"http://127.0.0.1:{proxy.server_port}")
        for key in ("no_proxy", "NO_PROXY"):
            monkeypatch.setenv(key, "")
        result = post_generate(
            f"http://127.0.0.1:{target.server_port}", {"prompt": "synthetic"}, 2
        )
        assert result["response"] == "local"
        assert target.requests[0]["path"] == "/api/generate"
        assert proxy.requests == []


def test_showcase_refuses_existing_hardlink(tmp_path):
    original = tmp_path / "original.txt"
    original.write_text("unchanged", encoding="utf-8")
    output = tmp_path / "showcase"
    output.mkdir()
    os.link(original, output / "README.md")
    with pytest.raises(ValueError):
        showcase.build_showcase(REPO, output)
    assert original.read_text(encoding="utf-8") == "unchanged"
    assert list(output.iterdir()) == [output / "README.md"]


def test_rejected_showcase_never_publishes(tmp_path, monkeypatch):
    output = tmp_path / "showcase"
    monkeypatch.setattr(showcase, "_readme", lambda: "Synthetic amount: $123.45")
    with pytest.raises(showcase.LeakDetectedError):
        showcase.build_showcase(REPO, output)
    assert not output.exists()
    assert list(tmp_path.iterdir()) == []
    output.mkdir()
    (output / "prior.txt").write_text("prior content", encoding="utf-8")
    with pytest.raises(ValueError):
        showcase.build_showcase(REPO, output)
    assert list(output.iterdir()) == [output / "prior.txt"]


@pytest.mark.parametrize(
    ("category", "sample"),
    [
        ("financial-amount", "$1,234.56"),
        ("financial-amount", "USD 25"),
        ("financial-amount", "$-25.00"),
        ("financial-amount", json.dumps({"total_cents": 12345})),
        ("unix-home-path", "/home/example/file"),
        ("unix-home-path", "/root/example"),
        ("credential-assignment", json.dumps({"password": "synthetic-value"})),
        ("credential-assignment", json.dumps({"password": "short"})),
        ("credential-assignment", json.dumps({"access_token": "synthetic-value"})),
        ("phone", "(202) 555-0100"),
        ("windows-user-path", json.dumps({"path": r"C:\Users\Example\file"})),
    ],
)
def test_showcase_scans_additional_private_formats(tmp_path, category, sample):
    (tmp_path / "sample.txt").write_text(sample, encoding="utf-8")
    with pytest.raises(showcase.LeakDetectedError) as caught:
        showcase.scan_for_leaks(tmp_path)
    assert caught.value.category == category
    assert sample not in str(caught.value)


def test_stalled_connection_times_out(tmp_path):
    with serve(tmp_path) as handle:
        runtime = handle.runtime
        with socket.create_connection(
            ("127.0.0.1", runtime.server.server_port), timeout=8
        ) as stalled:
            stalled.sendall(b"GET /api/status HTTP/1.1\r\n")
            assert stalled.recv(1) == b""
        response, _ = http_request(runtime, "GET", "/api/health")
        assert response.status == 200


@pytest.mark.parametrize(
    "sample",
    [HardwareTelemetry(90, 100, 6144, 30), HardwareTelemetry(45, 5600, 6144, 30)],
)
def test_safety_deferred_jobs_recover_only_with_guard(tmp_path, sample):
    sched = LocalScheduler(tmp_path / "scheduler.db")
    try:
        job = sched.enqueue("batch", {}, weight="heavy")

        def hot():
            return evaluate_hardware_safety(sample)

        def cool():
            return evaluate_hardware_safety(HardwareTelemetry(40, 100, 6144, 30))

        ran = []

        def execute(item):
            ran.append(item["id"])

        assert not sched.run_next(execute, hot, now=1)["ran"]
        assert not sched.run_next(execute, now=2)["ran"]
        assert not sched.run_next(execute, hot, now=3)["ran"]
        sched.set_lite_mode(True)
        assert not sched.run_next(execute, cool, now=4)["ran"]
        sched.set_lite_mode(False)
        sched.halt_all()
        assert not sched.run_next(execute, cool, now=5)["ran"]
        sched.resume()
        assert not sched.run_next(execute, now=6)["ran"]
        assert sched.run_next(execute, cool, now=7)["ran"]
        assert ran == [job["id"]]
        assert sched.summary()["counts"]["completed"] == 1
    finally:
        sched.close()


def test_dashboard_requires_auth_and_never_embeds_financials(tmp_path):
    with serve(tmp_path) as handle:
        runtime = handle.runtime
        client = runtime.ledger.register_client(
            handle.owner, "Synthetic client", "active"
        )
        runtime.ledger.record(
            handle.owner, client, "collected", 123456, sha256(b"synthetic").hexdigest()
        )
        for path in ("/", "/mode_controls.js"):
            denied, _ = http_request(runtime, "GET", path, auth=False)
            assert denied.status == 401
            denied, _ = http_request(runtime, "GET", path, host="example.test")
            assert denied.status == 403
        page, raw = http_request(runtime, "GET", "/")
        assert page.status == 200
        assert page.getheader("Cache-Control") == "no-store"
        assert "script-src 'self'" in page.getheader("Content-Security-Policy")
        assert "connect-src 'self'" in page.getheader("Content-Security-Policy")
        assert b'src="/mode_controls.js"' in raw
        assert b'type="password"' in raw
        assert runtime.csrf.encode() in raw
        script, js = http_request(runtime, "GET", "/mode_controls.js")
        assert script.status == 200
        assert script.getheader("Content-Type").startswith("text/javascript")
        assert b"createModeControls" in js
        status, status_raw = http_request(runtime, "GET", "/api/status")
        assert status.status == 200
        assert json.loads(status_raw)["financials"] == {
            "private": True,
            "unlocked": False,
        }
        for body in (raw, js, status_raw):
            for secret in (
                b"123456",
                b"total_cents",
                b"threshold_cents",
                b"Synthetic client",
                runtime.private_code.encode(),
            ):
                assert secret not in body


def hot():
    return evaluate_hardware_safety(HardwareTelemetry(90, 100, 6144, 30))


def cool():
    return evaluate_hardware_safety(HardwareTelemetry(40, 100, 6144, 30))


@pytest.mark.parametrize("control", ["lite", "halt"])
@pytest.mark.parametrize("release_during_probe", [False, True])
def test_safety_denial_survives_control_change(tmp_path, control, release_during_probe):
    path = tmp_path / "scheduler.db"
    sched = LocalScheduler(path)
    try:
        job = sched.enqueue("batch", {}, weight="heavy")
        ran = []

        def release():
            if control == "lite":
                sched.set_lite_mode(False)
            else:
                sched.resume()

        interrupted = threading.Event()
        changed = threading.Event()

        def probe():
            interrupted.set()
            assert changed.wait(2)
            return hot()

        def change_control():
            if interrupted.wait(2):
                if control == "lite":
                    sched.set_lite_mode(True)
                else:
                    sched.halt_all()
                if release_during_probe:
                    release()
                changed.set()

        controller = threading.Thread(target=change_control)
        controller.start()
        try:
            result = sched.run_next(ran.append, probe, now=1)
        finally:
            controller.join(3)
        assert not controller.is_alive()
        assert result["reason"] == "hard_stop"
        release()
        with sqlite3.connect(path) as db:
            row = db.execute(
                "SELECT status, defer_reason FROM local_scheduler_job WHERE id=?",
                (job["id"],),
            ).fetchone()
        assert row == ("deferred", "hard_stop")
        assert not sched.run_next(ran.append, now=2)["ran"]
        denied = sched.run_next(ran.append, hot, now=3)
        assert not denied["ran"]
        assert denied["defer_reason"] == "hard_stop"
        assert denied["safety"]["action"] == "hard_stop"
        assert sched.run_next(ran.append, cool, now=4)["ran"]
        assert [item["id"] for item in ran] == [job["id"]]
    finally:
        sched.close()


def test_safety_deferred_job_gets_considered_with_pending_work(tmp_path):
    sched = LocalScheduler(tmp_path / "scheduler.db")
    try:
        first = sched.enqueue("first", {})
        ran = []
        assert not sched.run_next(ran.append, hot, now=1)["ran"]
        second = sched.enqueue("second", {})
        assert sched.run_next(ran.append, cool, now=2)["ran"]
        assert sched.run_next(ran.append, cool, now=3)["ran"]
        assert [item["id"] for item in ran] == [first["id"], second["id"]]
    finally:
        sched.close()


def test_denied_deferred_job_does_not_starve_pending_job(tmp_path):
    sched = LocalScheduler(tmp_path / "scheduler.db")
    try:
        first = sched.enqueue("first", {})
        ran = []
        assert not sched.run_next(ran.append, hot, now=1)["ran"]
        second = sched.enqueue("second", {})
        decisions = iter((hot(), cool()))
        result = sched.run_next(ran.append, lambda: next(decisions), now=2)
        assert result["job_id"] == second["id"]
        assert result["ran"] is True
        assert [job["id"] for job in ran] == [second["id"]]
        denied = sched.run_next(ran.append, hot, now=3)
        assert denied["reason"] == "idle"
        assert denied["job_id"] == first["id"]
        assert sched.summary()["counts"]["deferred"] == 1
    finally:
        sched.close()


@pytest.mark.parametrize("control", ["pause", "halt", "lite"])
@pytest.mark.parametrize("previously_deferred", [False, True])
def test_allowed_probe_rechecks_controls(tmp_path, control, previously_deferred):
    path = tmp_path / "scheduler.db"
    sched = LocalScheduler(path)
    try:
        job = sched.enqueue("batch", {}, weight="heavy")
        ran = []
        if previously_deferred:
            assert not sched.run_next(ran.append, hot, now=1)["ran"]

        def probe():
            if control == "pause":
                sched.pause()
            elif control == "halt":
                sched.halt_all()
            else:
                sched.set_lite_mode(True)
            return cool()

        assert not sched.run_next(ran.append, probe, now=2)["ran"]
        assert ran == []
        with sqlite3.connect(path) as db:
            status, reason = db.execute(
                "SELECT status, defer_reason FROM local_scheduler_job WHERE id=?",
                (job["id"],),
            ).fetchone()
        expected = {"pause": "pending", "halt": "halted", "lite": "deferred"}
        assert status == (
            "deferred"
            if previously_deferred and control == "pause"
            else expected[control]
        )
        assert reason == (
            "hard_stop"
            if previously_deferred
            else "lite_mode"
            if control == "lite"
            else None
        )
        sched.resume()
        sched.set_lite_mode(False)
        if previously_deferred:
            assert not sched.run_next(ran.append, now=3)["ran"]
        assert sched.run_next(ran.append, cool, now=4)["ran"]
        assert [item["id"] for item in ran] == [job["id"]]
    finally:
        sched.close()


@pytest.mark.parametrize(
    ("allowed", "action"), [(True, "hard_stop"), (True, "throttle"), (False, "allow")]
)
def test_inconsistent_safety_decision_rejected(tmp_path, allowed, action):
    sched = LocalScheduler(tmp_path / "scheduler.db")
    try:
        sched.enqueue("batch", {})
        ran = []
        decision = SimpleNamespace(allowed=allowed, action=action, to_dict=lambda: {})
        with pytest.raises(ValueError, match="safety decision required"):
            sched.run_next(ran.append, lambda: decision, now=1)
        assert ran == []
        assert sched.summary()["counts"]["pending"] == 1
    finally:
        sched.close()


def test_safety_denial_commits_before_serialization(tmp_path):
    path = tmp_path / "scheduler.db"
    sched = LocalScheduler(path)
    try:
        job = sched.enqueue("batch", {})
        ran = []

        def broken_serializer():
            raise RuntimeError("serialization failed")

        decision = SimpleNamespace(
            allowed=False, action="hard_stop", to_dict=broken_serializer
        )
        with pytest.raises(RuntimeError, match="serialization failed"):
            sched.run_next(ran.append, lambda: decision, now=1)
        with sqlite3.connect(path) as db:
            row = db.execute(
                "SELECT status, defer_reason FROM local_scheduler_job WHERE id=?",
                (job["id"],),
            ).fetchone()
        assert row == ("deferred", "hard_stop")
        assert not sched.run_next(ran.append, now=2)["ran"]
        assert ran == []
    finally:
        sched.close()


@pytest.mark.parametrize(
    ("category", "sample"),
    [
        ("phone", "202" + "555" + "0100"),
        ("credential-assignment", "client_secret=synthetic"),
        ("credential-assignment", "refresh_token=synthetic"),
        ("credential-assignment", "private-code=synthetic"),
        ("credential-assignment", "password = redacted-extra"),
        ("credential-assignment", "apiKey: null-extra"),
        ("financial-amount", "25USD"),
        ("financial-amount", "balance_cents: 42"),
        ("private-key", "-----BEGIN " + "EC PRIVATE KEY-----"),
    ],
)
def test_stage8c_showcase_leaks(tmp_path, category, sample):
    (tmp_path / "sample.txt").write_text(sample, encoding="utf-8")
    with pytest.raises(showcase.LeakDetectedError) as caught:
        showcase.scan_for_leaks(tmp_path)
    assert caught.value.category == category


def test_showcase_accepts_unassigned_credentials(tmp_path):
    (tmp_path / "sample.txt").write_text(
        "apiKey: null\npassword = redacted\n", encoding="utf-8"
    )
    showcase.scan_for_leaks(tmp_path)


def test_lite_mode_rejects_financial_unlock_at_api(tmp_path):
    with serve(tmp_path) as handle:
        runtime = handle.runtime
        headers = {"X-Jarvis-Private-Code": runtime.private_code}
        runtime.enable_lite()
        denied, raw = http_request(
            runtime, "GET", "/api/private/financials", headers=headers
        )
        assert denied.status == 403
        assert json.loads(raw) == {
            "error": "private_financials_locked",
            "private": True,
            "unlocked": False,
        }
        runtime.disable_lite()
        opened, raw = http_request(
            runtime, "GET", "/api/private/financials", headers=headers
        )
        assert opened.status == 200
        assert json.loads(raw)["unlocked"] is True


def test_deadline_during_response_does_not_raise_server_error(tmp_path, monkeypatch):
    with serve(tmp_path) as handle:
        runtime = handle.runtime
        runtime.server.RequestHandlerClass.connection_deadline = 0.4
        release = threading.Event()
        started = threading.Event()
        errors = []

        def slow_pause():
            started.set()
            assert release.wait(3)
            return {"paused": True}

        monkeypatch.setattr(runtime, "pause_scheduler", slow_pause)
        monkeypatch.setattr(
            runtime.server, "handle_error", lambda *args: errors.append(True)
        )
        port = runtime.server.server_port
        auth = b64encode(("owner:" + runtime.owner_code).encode()).decode()
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=3) as client:
                client.sendall(
                    (
                        f"POST /api/scheduler/pause HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                        f"Authorization: Basic {auth}\r\nX-CSRF-Token: {runtime.csrf}\r\n"
                        "Content-Length: 0\r\n\r\n"
                    ).encode()
                )
                assert started.wait(2)
                assert client.recv(1) == b""
        finally:
            release.set()
        response, _ = http_request(runtime, "GET", "/api/runner/status")
        assert response.status == 200
        assert errors == []


@pytest.mark.parametrize(
    ("category", "sample"),
    [
        ("credential-assignment", json.dumps({"apiKey": "synthetic"})),
        ("credential-assignment", json.dumps({"private_code": 123456})),
        ("credential-assignment", "password=synthetic"),
        (
            "credential-assignment",
            "db_" + "pass" + "word" + chr(61) + chr(34) + "synthetic" + chr(34),
        ),
        ("credential-assignment", "private_code=!synthetic"),
        ("credential-assignment", "access_token: 123456"),
        ("financial-amount", "$.50"),
        ("financial-amount", "25 USD"),
        ("windows-user-path", r"c:\users\example\file"),
        ("windows-user-path", "c:/users/example/file"),
        ("phone", "(202)5550100"),
    ],
)
def test_additional_showcase_leaks(tmp_path, category, sample):
    (tmp_path / "sample.txt").write_text(sample, encoding="utf-8")
    with pytest.raises(showcase.LeakDetectedError) as caught:
        showcase.scan_for_leaks(tmp_path)
    assert caught.value.category == category


def test_slow_drip_connection_has_total_deadline(tmp_path):
    with serve(tmp_path) as handle:
        runtime = handle.runtime
        # Exercise the real timeout handler with a shorter deadline than the
        # inactivity timeout, without slowing the test suite by ten seconds.
        runtime.server.RequestHandlerClass.connection_deadline = 0.6
        with socket.create_connection(
            ("127.0.0.1", runtime.server.server_port), timeout=2
        ) as stalled:
            start = time.monotonic()
            stalled.sendall(b"GET /api/status HTTP/1.1\r\n")
            deadline = start + 2
            disconnected = False
            while time.monotonic() < deadline:
                try:
                    stalled.sendall(b"x")
                    stalled.settimeout(0.1)
                    if stalled.recv(1) == b"":
                        disconnected = True
                        break
                except TimeoutError:
                    continue
                except ConnectionError:
                    disconnected = True
                    break
            assert disconnected
            assert time.monotonic() - start < 2
        response, _ = http_request(runtime, "GET", "/api/health")
        assert response.status == 200
