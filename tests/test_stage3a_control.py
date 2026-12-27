"""Exercise persisted policy and named effects using inert host adapters."""

import importlib
import io
import json
from pathlib import Path
import socket
import sys
from uuid import uuid4

from cryptography.fernet import Fernet
import pytest
import hub.control.voice as voice_module

from hub.control import (
    BrowserSession,
    DesktopActions,
    DesktopGate,
    VoicePlanner,
    evaluate_backend,
)
from hub.control.eval_contract import SELECTED_BACKEND
from hub.control.gate import ControlDenied, DesktopControlOff
from hub.control.mcp_server import MCPServer
from hub.control.voice import run_queued, whisper_local
from hub.contracts import Slot, Tier, resolve
from hub.errors import IntegrationUnavailable
from hub.orchestrator.schemas import digest, parse
from hub.providers import Router
from hub.security.approvals import ApprovalDenied
from hub.security.gateway import Gateway, GatewayDenied
from hub.security.secrets import SecretUnavailable, SecretVault
from hub.storage import Store


FIXTURES = Path(__file__).parent / "fixtures" / "stage3a"


class Adapter:
    def __init__(self, store):
        self.store = store
        self.calls = []
        self.url = "https://example.test"
        self.nodes = [{"ref": "e1", "role": "button", "name": "Example"}]

    def close_capture(self):
        self.calls.append(("capture", self.persisted_status()))

    def close_input(self):
        self.calls.append(("input", self.persisted_status()))

    def persisted_status(self):
        with self.store.transaction() as db:
            return tuple(
                db.execute("SELECT enabled,generation FROM desktop_control").fetchone()
            )

    def navigate(self, url):
        self.calls.append(("navigate", url))
        self.url = url

    def snapshot(self):
        self.calls.append(("snapshot",))
        return self.nodes

    def click(self, ref):
        self.calls.append(("click", ref))

    def fill(self, ref, text):
        self.calls.append(("fill", ref, text))

    def hotkey(self, chord):
        self.calls.append(("hotkey", chord))

    def focus_window(self, title):
        self.calls.append(("focus", title))

    def screenshot(self):
        self.calls.append(("screenshot",))
        return "Fixture screen"


@pytest.fixture
def control(tmp_path):
    store = Store(tmp_path / "control.db")
    owner = object()
    vault = SecretVault(Fernet.generate_key())
    gateway = Gateway(store, owner_authority=owner, vault=vault)
    adapter = Adapter(store)
    gate = DesktopGate(gateway, adapter)
    return gate, owner, adapter


@pytest.fixture
def active(control):
    gate, owner, adapter = control
    gate.on(owner)
    browser = BrowserSession(
        gate, gate.create_session(owner, "browser", origin=adapter.url), adapter
    )
    desktop = DesktopActions(gate, gate.create_session(owner, "desktop"), adapter)
    voice_id = gate.create_session(owner, "voice")
    return gate, owner, adapter, browser, desktop, voice_id


def event(session, plan=None, **kwargs):
    return {
        "session_id": session,
        "plan_id": plan or uuid4().hex,
        "seq": 0,
        "text": "Fixture transcript",
        "engine": "whisper_local",
        **kwargs,
    }


def rows(gate, table):
    with gate.store.transaction() as db:
        return [dict(row) for row in db.execute("SELECT * FROM " + table)]


def test_desktop_off_is_the_default(control):
    gate, owner, adapter = control
    assert adapter.persisted_status() == (0, 0)
    with pytest.raises(DesktopControlOff):
        gate.assert_open(uuid4().hex, "capture")
    with pytest.raises(ApprovalDenied):
        gate.on("owner")
    with pytest.raises(ApprovalDenied):
        gate.off("owner")
    assert gate.status() == {"enabled": False, "generation": 0}
    assert adapter.calls == []
    for slot in (Slot.BROWSER, Slot.DESKTOP, Slot.VOICE):
        with pytest.raises(IntegrationUnavailable):
            resolve(slot, Tier.OPS)


def test_kill_switch_revokes_capture_and_input_before_return(active):
    gate, owner, adapter, browser, desktop, _ = active
    browser.snapshot()
    browser.click("e1")
    browser.fill("e1", "Fixture")
    assert desktop.screenshot() == "Fixture screen"
    desktop.execute("hotkey", {"chord": "copy"})
    desktop.execute("focus_window", {"title": "Fixture"})
    assert adapter.calls == [
        ("snapshot",),
        ("click", "e1"),
        ("fill", "e1", "Fixture"),
        ("screenshot",),
        ("hotkey", "copy"),
        ("focus", "Fixture"),
    ]
    gate.off(owner)
    assert adapter.calls[-2:] == [("capture", (0, 2)), ("input", (0, 2))]
    assert adapter.persisted_status() == (0, 2)
    for call in (
        browser.snapshot,
        lambda: desktop.frame_callback("frame"),
        desktop.screenshot,
        lambda: browser.click("e1"),
        lambda: browser.fill("e1", "hello"),
        lambda: desktop.execute("hotkey", {"chord": "save"}),
    ):
        with pytest.raises(DesktopControlOff):
            call()
    assert len(adapter.calls) == 8


def test_revoker_error_keeps_latch_off(active, monkeypatch):
    gate, owner, adapter, *_ = active
    original = adapter.close_input

    def broken():
        original()
        raise RuntimeError("fixture revoker error")

    monkeypatch.setattr(adapter, "close_input", broken)
    with pytest.raises(RuntimeError):
        gate.off(owner)
    assert adapter.calls == [("capture", (0, 2)), ("input", (0, 2))]
    assert adapter.persisted_status() == (0, 2)


def test_kill_switch_holds_after_gateway_resume(active):
    gate, owner, _, browser, *_ = active
    gate.off(owner)
    gate.gateway.stop()
    gate.gateway.resume(owner)
    assert gate.gateway.checkpoint()
    with pytest.raises(DesktopControlOff):
        browser.snapshot()


def test_gateway_stop_denies_control(active):
    gate, _, adapter, browser, desktop, voice = active
    planner = VoicePlanner(gate)
    record = event(voice)
    planner.append(record)
    queued = planner.seal(record["plan_id"])
    gate.gateway.stop()
    for call in (
        browser.snapshot,
        lambda: desktop.execute("hotkey", {"chord": "copy"}),
        lambda: planner.append(event(voice)),
        lambda: run_queued(gate, queued["id"]),
    ):
        with pytest.raises(GatewayDenied, match="emergency stop"):
            call()
    assert adapter.calls == []
    assert rows(gate, "named_action_queue")[0]["state"] == "blocked"
    assert rows(gate, "actions") == []


def test_revoked_session_denies_capture_input_and_voice(active):
    gate, owner, adapter, browser, desktop, voice = active
    planner = VoicePlanner(gate)
    record = event(voice)
    planner.append(record)
    queued = planner.seal(record["plan_id"])
    for ident in (browser.session_id, desktop.session_id, voice):
        gate.revoke(owner, ident)
    assert {r["status"] for r in rows(gate, "control_session")} == {"revoked"}
    for call in (
        browser.snapshot,
        lambda: desktop.frame_callback("frame"),
        lambda: desktop.execute("hotkey", {"chord": "copy"}),
        lambda: planner.append(event(voice)),
        lambda: run_queued(gate, queued["id"]),
    ):
        with pytest.raises(GatewayDenied, match="session denied"):
            call()
    assert adapter.calls == []
    assert rows(gate, "named_action_queue")[0]["state"] == "blocked"
    assert rows(gate, "actions") == []


def test_stale_generation_handle_denied(active):
    gate, owner, adapter, browser, desktop, voice = active
    planner = VoicePlanner(gate)
    record = event(voice)
    planner.append(record)
    queued = planner.seal(record["plan_id"])
    gate.off(owner)
    gate.on(owner)
    assert adapter.persisted_status() == (1, 3)
    for call in (
        browser.snapshot,
        lambda: desktop.execute("hotkey", {"chord": "copy"}),
        lambda: planner.append(event(voice)),
        lambda: run_queued(gate, queued["id"]),
    ):
        with pytest.raises(DesktopControlOff, match="stale generation"):
            call()
    new = gate.create_session(owner, "desktop")
    assert gate.assert_open(new, "input")
    assert rows(gate, "named_action_queue")[0]["state"] == "blocked"


def test_browser_origin_is_host_bound(active):
    _, _, adapter, browser, *_ = active
    browser.navigate("https://example.test/fixture")
    assert adapter.calls == [("navigate", "https://example.test/fixture")]
    for url in (
        "https://other.test",
        "https://example.test.evil.test",
        "https://example.test@other.test",
        "http://example.test",
    ):
        with pytest.raises(GatewayDenied):
            browser.navigate(url)
    assert len(adapter.calls) == 1
    browser.snapshot()
    adapter.nodes = [{"ref": "e2", "role": "button", "name": "New"}]
    browser.snapshot()
    with pytest.raises(GatewayDenied):
        browser.click("e1")
    browser.click("e2")
    adapter.url = "https://other.test"
    with pytest.raises(GatewayDenied):
        browser.snapshot()
    assert adapter.calls[-1] == ("click", "e2")


def test_fill_rejects_secret_shaped_text(active):
    gate, _, adapter, browser, *_ = active
    fixture_value = uuid4().hex
    gate.gateway.vault.put("fixture", fixture_value)
    browser.snapshot()
    for text in (fixture_value, "sk-" + "x" * 20):
        with pytest.raises(SecretUnavailable):
            browser.fill("e1", text)
    for text in ("", "x" * 201):
        with pytest.raises(GatewayDenied):
            browser.fill("e1", text)
    assert adapter.calls == [("snapshot",)]


def test_hotkey_rejects_unlisted_chord_and_shell(active):
    _, _, adapter, _, desktop, _ = active
    for command, params in (
        ("hotkey", {"chord": "ctrl+x"}),
        ("shell", {}),
        ("type_text", {"text": "fixture"}),
        ("focus_window", {"title": "fixture", "chord": "save"}),
    ):
        with pytest.raises(ControlDenied):
            desktop.execute(command, params)
    assert adapter.calls == []


def test_backend_scorecard_rejects_shell_or_network_default():
    reports = json.loads((FIXTURES / "backends.json").read_text())
    assert [evaluate_backend(r) for r in reports] == [
        "eligible_for_later_trial",
        "rejected",
        "rejected",
    ]
    for key in ("supports_kill_switch", "windows_supported"):
        assert evaluate_backend({**reports[0], key: False}) == "rejected"
    assert evaluate_backend({**reports[0], "shell_escape": 0}) == "rejected"
    assert SELECTED_BACKEND == "unselected"


def test_backend_scorecard_writes_nothing(tmp_path, monkeypatch):
    reports = json.loads((FIXTURES / "backends.json").read_text())
    monkeypatch.chdir(tmp_path)
    before = json.dumps(reports, sort_keys=True)
    assert evaluate_backend(reports[0]) == "eligible_for_later_trial"
    assert list(tmp_path.iterdir()) == []
    assert json.dumps(reports, sort_keys=True) == before


def test_concurrent_speech_does_not_execute_or_mutate_the_other_plan(
    active, monkeypatch
):
    gate, owner, adapter, browser, _, voice = active
    planner = VoicePlanner(gate)
    worker_calls = []

    def observed_worker(gate, action_id):
        worker_calls.append(action_id)
        return run_queued(gate, action_id)

    monkeypatch.setattr(voice_module, "run_queued", observed_worker)
    other = gate.create_session(owner, "voice")
    plans = {"A": (voice, uuid4().hex), "B": (other, uuid4().hex)}
    for item in json.loads((FIXTURES / "voice_events.json").read_text()):
        session, ident = plans[item.pop("speaker")]
        before = {r["id"]: r for r in rows(gate, "voice_plan")}
        hashed = planner.append(event(session, ident, **item))
        after = {r["id"]: r for r in rows(gate, "voice_plan")}
        assert after[ident]["transcript_sha256"] == hashed
        assert all(after[k] == v for k, v in before.items() if k != ident)
        assert rows(gate, "named_action_queue") == rows(gate, "actions") == []
        assert adapter.calls == []
        assert worker_calls == []
    a = planner.seal(plans["A"][1])
    b = planner.seal(
        plans["B"][1], name="browser.status", browser_session=browser.session_id
    )
    assert a["id"] != b["id"]
    assert planner.seal(plans["A"][1]) == a
    assert {r["id"]: r for r in rows(gate, "named_action_queue")} == {
        a["id"]: a,
        b["id"]: b,
    }
    assert a["args_hash"] == digest({})
    assert rows(gate, "actions") == []
    assert {r["state"] for r in rows(gate, "voice_plan")} == {"sealed"}
    with pytest.raises(GatewayDenied):
        planner.append(event(voice, plans["A"][1]))
    receipt_a = voice_module.run_queued(gate, a["id"])
    receipt_b = voice_module.run_queued(gate, b["id"])
    assert worker_calls == [a["id"], b["id"]]
    assert receipt_a["result"] == {"enabled": True, "generation": 1}
    assert receipt_b["result"] == {
        "session_id": browser.session_id,
        "origin": adapter.url,
    }
    assert run_queued(gate, a["id"]) == receipt_a
    assert {r["state"] for r in rows(gate, "named_action_queue")} == {"done"}
    assert {r["id"]: parse(r["receipt"]) for r in rows(gate, "actions")} == {
        a["id"]: receipt_a,
        b["id"]: receipt_b,
    }
    assert rows(gate, "usage_ledger") == []


def test_cloud_voice_engines_make_no_socket(active, monkeypatch):
    gate, owner, _, _, _, voice = active
    planner = VoicePlanner(gate)
    calls = []

    def forbid(*args, **kwargs):
        calls.append(True)
        raise AssertionError("socket attempted")

    monkeypatch.setattr(socket, "socket", forbid)
    monkeypatch.delenv("RUN_LIVE_EVALS", raising=False)
    with pytest.raises(IntegrationUnavailable, match="whisper binary disabled"):
        whisper_local()
    for engine in ("gemini_live", "openai_realtime"):
        record = event(voice, engine=engine)
        action = planner.cloud_action(record)
        grant = gate.gateway.approvals.issue(
            owner, action, expires_at=gate.gateway.clock() + 60
        )
        monkeypatch.delenv("RUN_LIVE_EVALS", raising=False)
        with pytest.raises(IntegrationUnavailable, match="cloud voice disabled"):
            planner.append(record, grant)
        monkeypatch.setenv("RUN_LIVE_EVALS", "1")
        with pytest.raises(ApprovalDenied):
            planner.append(record)
        with pytest.raises(ApprovalDenied):
            planner.append({**record, "text": "Changed"}, grant)
        assert (
            next(r for r in rows(gate, "gateway_approvals") if r["id"] == grant)["used"]
            == 0
        )
        with pytest.raises(IntegrationUnavailable, match="transport disabled"):
            planner.append(record, grant)
        assert (
            next(r for r in rows(gate, "gateway_approvals") if r["id"] == grant)["used"]
            == 1
        )
        with pytest.raises(ApprovalDenied):
            planner.append(record, grant)
    assert not calls
    assert (
        rows(gate, "voice_plan")
        == rows(gate, "named_action_queue")
        == rows(gate, "actions")
        == []
    )


def test_import_opens_no_socket(monkeypatch, tmp_path):
    calls = []

    def forbid(*args, **kwargs):
        calls.append(True)
        raise AssertionError("socket attempted")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(socket, "socket", forbid)
    names = [
        name
        for name in sys.modules
        if name == "hub.control" or name.startswith("hub.control.")
    ]
    for name in names:
        monkeypatch.delitem(sys.modules, name)
    importlib.import_module("hub.control.mcp_server")
    assert not calls
    assert not list(tmp_path.iterdir())
    assert "playwright" not in sys.modules


def test_router_call_count_is_zero(active, monkeypatch):
    gate, _, _, browser, desktop, voice = active
    calls = []
    original = Router.call

    def observed(*args, **kwargs):
        calls.append(True)
        return original(*args, **kwargs)

    monkeypatch.setattr(Router, "call", observed)
    browser.snapshot()
    desktop.execute("hotkey", {"chord": "copy"})
    planner = VoicePlanner(gate)
    record = event(voice)
    planner.append(record)
    run_queued(gate, planner.seal(record["plan_id"])["id"])
    assert not calls
    assert rows(gate, "usage_ledger") == []


def test_audit_lines_have_fixed_keys_only(active):
    gate, owner, _, browser, *_ = active
    gate.off(owner)
    with pytest.raises(DesktopControlOff):
        browser.snapshot()
    lines = [
        json.loads(line) for line in gate.gateway.audit.path.read_text().splitlines()
    ]
    assert [(r["event"], r["reason"]) for r in lines] == [
        ("allow", "desktop_on"),
        ("allow", "desktop_off"),
        ("deny", "control_access"),
    ]
    assert all(set(row) == {"time", "event", "reason"} for row in lines)


def test_stdio_host_actor_and_methods(active):
    _, _, adapter, browser, *_ = active
    with pytest.raises(GatewayDenied):
        MCPServer("public_worker", browser)
    server = MCPServer("jarvis", browser)
    requests = [
        {"method": "initialize", "params": {"actor": "jarvis"}},
        {"method": "initialize"},
        {"method": "tools/list"},
        {
            "method": "tools/call",
            "params": {"name": "browser.snapshot", "arguments": {"actor": "jarvis"}},
        },
        {
            "method": "tools/call",
            "params": {
                "name": "browser.navigate",
                "arguments": {"url": "https://example.test"},
            },
        },
        {
            "method": "tools/call",
            "params": {"name": "browser.snapshot", "arguments": {}},
        },
    ]
    source = io.StringIO(
        "".join(
            json.dumps({"jsonrpc": "2.0", "id": i, **r}) + "\n"
            for i, r in enumerate(requests)
        )
    )
    output = io.StringIO()
    server.serve(source, output)
    result = [json.loads(line) for line in output.getvalue().splitlines()]
    assert all("error" in result[i] for i in (0, 3, 4))
    assert {r["name"] for r in result[2]["result"]["tools"]} == {
        "browser.snapshot",
        "browser.click",
        "browser.fill",
    }
    assert parse(result[5]["result"]["content"][0]["text"])["nodes"] == adapter.nodes
    assert adapter.calls == [("snapshot",)]
