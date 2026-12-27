"""Stage 3B enforcement against isolated SQLite and encrypted fixture state."""

import importlib
import json
from pathlib import Path
import socket
import sys
from uuid import uuid4

from cryptography.fernet import Fernet
import pytest

from hub.briefing import Briefing, LocalBriefingVault
from hub.contracts import Tier
from hub.control.gate import DesktopGate
from hub.control.remote import CATALOG, OutboundQueue, RemoteBridge
from hub.devices.registry import Registry
from hub.errors import IntegrationUnavailable
from hub.orchestrator.schemas import parse
from hub.orchestrator.tools import Tool
from hub.providers import Router
from hub.security.approvals import ApprovalDenied
from hub.security.gateway import GatewayDenied
from hub.security.secrets import SecretVault
from hub.stage1a import Hub


NAMES = {
    "briefing.labels",
    "desktop.kill_status",
    "media.queue_status",
    "session.revoke_self",
}
FIXTURES = Path(__file__).parent / "fixtures" / "stage3b" / "envelopes.json"


class Revoker:
    def close_capture(self):
        pass

    def close_input(self):
        pass


@pytest.fixture
def setup(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("model call attempted")

    monkeypatch.setattr(Router, "call", forbidden)
    owner, now = object(), [1000.0]
    vault = SecretVault(Fernet.generate_key())
    token = uuid4().hex + uuid4().hex
    vault.put("remote_queue", token)
    hub = Hub(
        tmp_path / "remote.db",
        Path("config/jarvis.toml"),
        read_tools=(
            Tool(
                "fixture.status",
                "fixture",
                "fixture read",
                frozenset({Tier.OPS}),
                (),
                lambda args, aid: {"ok": True},
            ),
        ),
        gateway_options={
            "owner_authority": owner,
            "clock": lambda: now[0],
            "vault": vault,
        },
    )
    gate = DesktopGate(hub.gateway, Revoker())
    gate.on(owner)
    bridge = RemoteBridge(gate)
    private = LocalBriefingVault(hub.gateway.approvals, Fernet.generate_key())
    private.write(owner, ["fixture private reminder"], ["fixture private medication"])
    briefing = Briefing(hub, Path("config/jarvis.toml"), private_vault=private)
    snapshot = briefing.snapshot(owner)
    bridge.publish_briefing(owner, snapshot)
    return bridge, owner, now, token, hub, snapshot


def envelope(setup, role="phone", name="media.queue_status", **changes):
    bridge, owner, now, token, *_ = setup
    session = bridge.create_session(owner, role, expires=now[0] + 60)
    return {
        "role": role,
        "session_id": session,
        "name": name,
        "args": {},
        "nonce": uuid4().hex + uuid4().hex,
        "token": token,
        **changes,
    }


def rows(setup, table):
    with setup[0].store.transaction() as db:
        return [dict(row) for row in db.execute("SELECT * FROM " + table)]


def session_row(setup, data):
    return next(
        row for row in rows(setup, "control_session") if row["id"] == data["session_id"]
    )


def assert_no_execution(setup):
    assert rows(setup, "actions") == []
    assert rows(setup, "named_action_queue") == []
    assert rows(setup, "remote_nonce") == []
    assert rows(setup, "usage_ledger") == []


def test_catalog_rejects_shell_and_extra_args(setup):
    bridge = setup[0]
    assert CATALOG == NAMES
    schema = json.loads(Path("schemas/control/remote_envelope.schema.json").read_text())
    assert set(schema["properties"]["name"]["enum"]) == NAMES
    data = envelope(setup)
    for name in ("shell", "powershell", "cmd", "desktop.status"):
        with pytest.raises(GatewayDenied):
            bridge.ingest({**data, "name": name})
    for key in ("shell", "argv", "command", "cmd", "url", "peer", "actor"):
        with pytest.raises(GatewayDenied):
            bridge.ingest({**data, key: "fixture"})
        with pytest.raises(GatewayDenied):
            bridge.ingest({**data, "args": {key: "fixture"}})
    for change in (
        {"args": []},
        {"nonce": "a" * 63},
        {"nonce": "g" * 64},
        {"token": "x" * 31},
    ):
        with pytest.raises(GatewayDenied):
            bridge.ingest({**data, **change})
    assert_no_execution(setup)


def test_token_mismatch_and_nonce_replay_denied(setup):
    bridge, _, now, token, *_ = setup
    data = envelope(setup)
    wrong = uuid4().hex + uuid4().hex
    with pytest.raises(GatewayDenied) as error:
        bridge.ingest({**data, "token": wrong})
    assert wrong not in str(error.value)
    assert_no_execution(setup)
    receipt = bridge.ingest(data)
    with pytest.raises(GatewayDenied, match="nonce replay"):
        bridge.ingest(data)
    other = envelope(setup, role="car", nonce=data["nonce"])
    with pytest.raises(GatewayDenied, match="nonce replay"):
        bridge.ingest(other)
    assert rows(setup, "remote_nonce") == [{"nonce": data["nonce"], "at": now[0]}]
    assert rows(setup, "named_action_queue")[0]["state"] == "done"
    persisted = rows(setup, "actions")
    assert parse(persisted[0]["receipt"]) == receipt
    assert receipt["actor"] == "jarvis" and receipt["tier"] == Tier.OPS.value
    assert token not in json.dumps(persisted + rows(setup, "named_action_queue"))
    audit = bridge.gateway.audit.path.read_text()
    assert token not in audit and wrong not in audit
    assert all(
        set(json.loads(line)) == {"time", "event", "reason"}
        for line in audit.splitlines()
    )


def test_revoked_remote_session_denies_ingest(setup):
    bridge, owner, *_ = setup
    data = envelope(setup)
    with pytest.raises(ApprovalDenied):
        bridge.gate.revoke("owner", data["session_id"])
    bridge.gate.revoke(owner, data["session_id"])
    with pytest.raises(GatewayDenied, match="revoked"):
        bridge.ingest(data)
    assert session_row(setup, data)["status"] == "revoked"
    assert session_row(setup, data)["revocation_reason"] == "owner"
    assert_no_execution(setup)


def test_expired_remote_session_revokes_and_runs_nothing(setup):
    bridge, _, now, *_ = setup
    data = envelope(setup)
    now[0] = session_row(setup, data)["expires"]
    with pytest.raises(GatewayDenied, match="expired"):
        bridge.ingest(data)
    assert session_row(setup, data)["status"] == "revoked"
    assert session_row(setup, data)["revocation_reason"] == "expired"
    assert_no_execution(setup)


def test_lost_connectivity_leaves_action_unexecuted(setup, monkeypatch):
    bridge = setup[0]
    data = envelope(setup)
    action = bridge.enqueue(data)

    def down(peer, *, direction):
        assert direction == "outbound"
        raise IntegrationUnavailable("link down")

    monkeypatch.setenv("JARVIS_TAILSCALE_ENABLE", "1")
    bridge.outbound = OutboundQueue({"fixture-peer"}, dial=down)
    with pytest.raises(IntegrationUnavailable, match="link down"):
        bridge.poll("fixture-peer")
    queued = rows(setup, "named_action_queue")
    assert len(queued) == 1 and queued[0]["id"] == action
    assert queued[0]["state"] in ("queued", "link_down")
    assert rows(setup, "actions") == []
    assert len(rows(setup, "remote_nonce")) == 1
    assert rows(setup, "usage_ledger") == []


def test_tailscale_poll_is_outbound_and_disabled_by_default(setup, monkeypatch):
    bridge = setup[0]
    calls = []
    data = envelope(setup)

    def dial(peer, *, direction):
        calls.append((peer, direction))
        return data

    bridge.outbound = OutboundQueue({"fixture-peer"}, dial=dial)
    monkeypatch.delenv("JARVIS_TAILSCALE_ENABLE", raising=False)
    with pytest.raises(IntegrationUnavailable, match="tailscale disabled"):
        bridge.poll("fixture-peer")
    assert calls == []
    monkeypatch.setenv("JARVIS_TAILSCALE_ENABLE", "1")
    with pytest.raises(GatewayDenied, match="peer denied"):
        bridge.poll("other-peer")
    assert calls == []
    assert bridge.poll("fixture-peer")["result"] == {"count": 0}
    assert calls == [("fixture-peer", "outbound")]
    assert rows(setup, "named_action_queue")[0]["state"] == "done"


def test_listen_method_is_absent():
    queue = OutboundQueue(set())
    assert all(not hasattr(queue, method) for method in ("listen", "bind", "accept"))


def test_phone_car_and_jarvis_admin_share_the_catalog(setup):
    bridge = setup[0]
    templates = json.loads(FIXTURES.read_text())
    assert {item["role"] for item in templates} == {"phone", "car", "jarvis_admin"}
    for template in templates:
        data = envelope(setup, **template)
        session = data["session_id"]
        for name in sorted(NAMES - {"session.revoke_self"}):
            data.update(name=name, nonce=uuid4().hex + uuid4().hex)
            receipt = bridge.ingest(data)
            assert receipt["tool"] == name and receipt["actor"] == "jarvis"
        data.update(name="session.revoke_self", nonce=uuid4().hex + uuid4().hex)
        assert bridge.ingest(data)["result"] == {"status": "revoked"}
        assert session_row(setup, data)["id"] == session
        assert session_row(setup, data)["revocation_reason"] == "owner"
        with pytest.raises(GatewayDenied):
            bridge.ingest(
                {**data, "name": "desktop.kill_status", "nonce": uuid4().hex * 2}
            )
    assert len(rows(setup, "actions")) == 12
    assert len(rows(setup, "remote_nonce")) == 12
    assert all(row["state"] == "done" for row in rows(setup, "named_action_queue"))


def test_remote_cannot_enqueue_hotkey_send_or_spend(setup):
    bridge, owner, now, _, hub, _ = setup
    registry = Registry(hub.gateway)
    for role in ("phone", "car", "jarvis_admin"):
        data = envelope(setup, role=role)
        for name in ("hotkey", "desktop.hotkey", "send", "spend", "device.command"):
            with pytest.raises(GatewayDenied):
                bridge.ingest({**data, "name": name})
        with pytest.raises(GatewayDenied):
            bridge.ingest({**data, "actor": "jarvis"})
        with pytest.raises(GatewayDenied):
            bridge.ingest({**data, "role": "car" if role != "car" else "phone"})
        with pytest.raises(GatewayDenied):
            registry.command(role, {})
        with pytest.raises(GatewayDenied):
            hub.gateway.invoke(
                "fixture",
                "fixture.status",
                {},
                role,
                Tier.OPS,
                {"fixture"},
                {"fixture.status"},
            )
        with pytest.raises(GatewayDenied):
            bridge.gate.assert_open(data["session_id"], "input")
    with pytest.raises(ApprovalDenied):
        bridge.create_session("owner", "car", expires=now[0] + 60)
    local = bridge.gate.create_session(owner, "desktop")
    with pytest.raises(GatewayDenied):
        bridge.ingest({**data, "session_id": local})
    assert_no_execution(setup)


def test_briefing_labels_omit_tier1_fixtures(setup):
    bridge, _, _, _, _, snapshot = setup
    assert snapshot["private"]["reminders"] == ["fixture private reminder"]
    assert snapshot["private"]["medication_alerts"] == ["fixture private medication"]
    data = envelope(setup, name="briefing.labels")
    receipt = bridge.ingest(data)
    assert receipt["result"] == {
        "home_alerts": snapshot["home_alerts"],
        "health_failures": snapshot["health_failures"],
        "completed": [],
    }
    assert "fixture private" not in json.dumps(rows(setup, "actions"))


def test_kill_switch_blocks_remote_status_side_effects(setup):
    bridge, owner, *_ = setup
    status = envelope(setup, name="desktop.kill_status", role="car")
    other = envelope(setup)
    bridge.gate.off(owner)
    latch = bridge.gate.status()
    assert latch["enabled"] is False
    assert bridge.ingest(status)["result"] == latch
    assert bridge.gate.status() == latch
    with pytest.raises(GatewayDenied, match="kill switch"):
        bridge.ingest(other)
    assert session_row(setup, other)["revocation_reason"] == "kill_switch"
    assert len(rows(setup, "actions")) == 1
    bridge.gateway.stop()
    with pytest.raises(GatewayDenied, match="emergency stop"):
        bridge.ingest({**status, "nonce": uuid4().hex * 2})
    assert session_row(setup, status)["revocation_reason"] == "kill_switch"
    assert len(rows(setup, "actions")) == 1


def test_import_opens_no_socket(monkeypatch, tmp_path):
    def forbid(*args, **kwargs):
        pytest.fail("socket attempted")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(socket, "socket", forbid)
    monkeypatch.delitem(sys.modules, "hub.control.remote", raising=False)
    importlib.import_module("hub.control.remote")
    assert list(tmp_path.iterdir()) == []


def test_media_counts_only_queued_and_running_heavy_jobs(setup):
    bridge = setup[0]
    with bridge.store.transaction() as db:
        for state, heavy in (
            ("queued", 1),
            ("running", 1),
            ("orphaned", 1),
            ("done", 1),
            ("queued", 0),
        ):
            db.execute(
                "INSERT INTO jobs VALUES(?, 'LOCAL', ?, '{}', ?, 0, NULL, NULL, NULL)",
                (uuid4().hex, heavy, state),
            )
    assert bridge.ingest(envelope(setup, role="car"))["result"] == {"count": 2}
    assert rows(setup, "usage_ledger") == []
