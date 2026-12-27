"""Briefing integration through the real isolated hub and encrypted vault."""

from pathlib import Path
from shutil import copyfile
import json

from cryptography.fernet import Fernet
import pytest

from hub.briefing import Briefing
from hub.dashboard import render
from hub.devices import Registry
from hub.devices.alerts import home_alert_labels
from hub.memory.tier1_briefing import Tier1BriefingSource
from hub.memory.tier1_vault import Tier1Vault
from hub.stage1a import Hub
from test_stage2b_devices import pair


@pytest.fixture
def setup(tmp_path):
    owner, now = object(), [1000]
    settings = tmp_path / "config.toml"
    copyfile(Path("config/jarvis.toml"), settings)
    hub = Hub(
        tmp_path / "hub.db",
        settings,
        gateway_options={"owner_authority": owner, "clock": lambda: now[0]},
    )
    registry = Registry(hub.gateway)
    registry.enable_pairing(owner)
    vault = Tier1Vault(
        tmp_path / "vault.db", hub.gateway.approvals, Fernet.generate_key()
    )
    briefing = Briefing(
        hub,
        settings,
        private_vault=Tier1BriefingSource(vault),
        home_alerts=lambda: home_alert_labels(registry, now[0]),
    )
    return briefing, vault, registry, owner, now


def test_briefing_shows_medication_and_reminder(setup):
    briefing, vault, _, owner, _ = setup
    vault.write(owner, "medication", "fixture medication", briefing="medication")
    vault.write(owner, "sensitive", "fixture reminder", briefing="reminder")
    assert briefing.snapshot(owner)["private"] == {
        "reminders": ["fixture reminder"],
        "medication_alerts": ["fixture medication"],
    }


def test_briefing_omits_banking_tax_and_medical_bodies(setup):
    briefing, vault, _, owner, _ = setup
    for cls in ("banking", "tax", "medical", "sensitive", "medication"):
        vault.write(owner, cls, "fixture-hidden-" + cls)
    deleted = vault.write(owner, "sensitive", "fixture-revoked", briefing="reminder")
    vault.revoke(owner, deleted["id"])
    snapshot = briefing.snapshot(owner)
    assert snapshot["private"] == {"reminders": [], "medication_alerts": []}
    assert "fixture-hidden-" not in json.dumps(snapshot)
    assert "fixture-revoked" not in json.dumps(snapshot)
    with pytest.raises(ValueError):
        vault.write(owner, "banking", "fixture", briefing="reminder")


def test_home_alerts_list_stale_and_approval_devices(setup):
    briefing, _, registry, owner, now = setup
    assert briefing.snapshot(owner)["home_alerts"] == []
    light = pair((registry, owner, now))
    now[0] += 301
    lock = pair((registry, owner, now), "lock")
    timer = pair((registry, owner, now), "timer")
    registry.revoke(owner, timer["device_id"])
    assert set(briefing.snapshot(owner)["home_alerts"]) == {
        "stale:" + light["device_id"],
        "approval_required:" + lock["device_id"],
        "revoked:" + timer["device_id"],
    }


def test_missing_adapters_keep_stage1_unavailable_strings(setup):
    briefing, _, _, owner, _ = setup
    briefing.private_vault = None
    briefing.home_alerts = None
    snapshot = briefing.snapshot(owner)
    assert snapshot["private"]["status"] == "Local vault unavailable"
    assert snapshot["home_alerts"] == ["Home adapter unavailable"]


def test_dashboard_render_contains_alert_text(setup):
    briefing, vault, registry, owner, now = setup
    vault.write(
        owner, "medication", "fixture <medication> & alert", briefing="medication"
    )
    device = pair((registry, owner, now))
    now[0] += 301
    html = render(briefing.snapshot(owner), "fixture")
    assert "fixture &lt;medication&gt; &amp; alert" in html
    assert "fixture <medication>" not in html
    assert "stale:" + device["device_id"] in html
