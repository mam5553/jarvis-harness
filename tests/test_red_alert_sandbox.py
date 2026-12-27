"""Tests for Red-Alert Sandbox Mode controller, isolation rules, and HTTP routes."""

from __future__ import annotations

import html
import json
import re
from pathlib import Path
import sys
from typing import Any

import pytest

from hub.command_center import CommandCenter
from hub.control.red_alert_sandbox import (
    AUDIT_FILENAME,
    BANNER_TEXT,
    SCOPE_LABEL,
    STATE_FILENAME,
    WORKSPACE_DIRNAME,
    RedAlertDenied,
    RedAlertSandboxController,
)
from test_stage6_runtime import http_request, serve

REPO = Path(__file__).resolve().parents[1]


def _read_audit(state_dir: Path) -> list[dict[str, Any]]:
    audit_path = state_dir / AUDIT_FILENAME
    if not audit_path.exists():
        return []
    return [
        json.loads(line)
        for line in audit_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _arm(ctrl: RedAlertSandboxController) -> dict[str, Any]:
    return ctrl.arm_from_dashboard({"confirm": True, "source": "dashboard"})


def _write_state(state_dir: Path, payload: object) -> Path:
    state_dir.mkdir(parents=True, exist_ok=True)
    path = state_dir / STATE_FILENAME
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


# --- Default state, auth, CSRF, confirm, disarm, persistence ----------------


def test_default_off_fresh_state_dir(tmp_path: Path) -> None:
    with serve(tmp_path) as handle:
        rt = handle.runtime
        response, raw = http_request(rt, "GET", "/api/red-alert/status")
        assert response.status == 200
        assert json.loads(raw) == {
            "red_alert_sandbox_mode": False,
            "banner": "",
            "scope": SCOPE_LABEL,
            "staging_allowlist": [],
            "theme": "normal",
        }


def test_arm_requires_auth_csrf_confirm_and_dashboard_source(tmp_path: Path) -> None:
    with serve(tmp_path) as handle:
        rt = handle.runtime
        state_dir = Path(rt.hub.store.path).parent

        # Missing Basic auth -> 401
        resp, _ = http_request(
            rt,
            "POST",
            "/api/red-alert/arm",
            auth=False,
            csrf=rt.csrf,
            payload={"confirm": True, "source": "dashboard"},
        )
        assert resp.status == 401

        # Missing CSRF -> 403
        resp, _ = http_request(
            rt,
            "POST",
            "/api/red-alert/arm",
            payload={"confirm": True, "source": "dashboard"},
        )
        assert resp.status == 403

        # Invalid confirm / source / extra fields -> 400 and audited as refused_arm
        bad_payloads: list[dict[str, Any]] = [
            {"source": "dashboard"},
            {"confirm": False, "source": "dashboard"},
            {"confirm": "true", "source": "dashboard"},
            {"confirm": 1, "source": "dashboard"},
            {"confirm": True},
            {"confirm": True, "source": "cli"},
            {"confirm": True, "source": "dashboard", "extra": "nope"},
        ]
        for bad in bad_payloads:
            resp, _ = http_request(
                rt, "POST", "/api/red-alert/arm", csrf=rt.csrf, payload=bad
            )
            assert resp.status == 400, f"expected 400 for {bad}"

        assert rt.red_alert.is_armed() is False
        events = [entry["event"] for entry in _read_audit(state_dir)]
        assert events.count("refused_arm") == len(bad_payloads)

        # Valid arm persists state and status shows armed
        resp, raw = http_request(
            rt,
            "POST",
            "/api/red-alert/arm",
            csrf=rt.csrf,
            payload={"confirm": True, "source": "dashboard"},
        )
        assert resp.status == 200
        status = json.loads(raw)
        assert status["red_alert_sandbox_mode"] is True
        assert status["banner"] == BANNER_TEXT
        assert status["scope"] == SCOPE_LABEL
        assert status["theme"] == "red-alert"

        # Persisted in dedicated file and visible to a fresh controller
        saved = json.loads((state_dir / STATE_FILENAME).read_text(encoding="utf-8"))
        assert saved["red_alert_sandbox_mode"] is True
        reloaded = RedAlertSandboxController(state_dir)
        assert reloaded.is_armed() is True

        # Status endpoint reflects armed state
        resp, raw = http_request(rt, "GET", "/api/red-alert/status")
        assert resp.status == 200
        assert json.loads(raw)["red_alert_sandbox_mode"] is True


def test_disarm_requires_csrf_and_reverts(tmp_path: Path) -> None:
    with serve(tmp_path) as handle:
        rt = handle.runtime
        state_dir = Path(rt.hub.store.path).parent

        # Arm first
        resp, _ = http_request(
            rt,
            "POST",
            "/api/red-alert/arm",
            csrf=rt.csrf,
            payload={"confirm": True, "source": "dashboard", "csrf": rt.csrf},
        )
        assert resp.status == 200
        assert rt.red_alert.is_armed() is True

        # Missing CSRF -> 403
        resp, _ = http_request(
            rt, "POST", "/api/red-alert/disarm", payload={"source": "dashboard"}
        )
        assert resp.status == 403
        assert rt.red_alert.is_armed() is True

        # Invalid source / extra fields -> 400 and audited
        for bad in ({}, {"source": "agent"}, {"source": "dashboard", "confirm": True}):
            resp, _ = http_request(
                rt, "POST", "/api/red-alert/disarm", csrf=rt.csrf, payload=bad
            )
            assert resp.status == 400
        assert rt.red_alert.is_armed() is True

        # Valid one-click disarm -> 200 and reverts
        resp, raw = http_request(
            rt,
            "POST",
            "/api/red-alert/disarm",
            csrf=rt.csrf,
            payload={"source": "dashboard"},
        )
        assert resp.status == 200
        status = json.loads(raw)
        assert status["red_alert_sandbox_mode"] is False
        assert status["banner"] == ""
        assert status["theme"] == "normal"

        events = [entry["event"] for entry in _read_audit(state_dir)]
        assert "arm" in events
        assert "refused_disarm" in events
        assert "disarm" in events


# --- Automated refusal & tool registry isolation ----------------------------


def test_automated_arm_refused_and_command_cannot_arm(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def offline(*_args: Any, **_kwargs: Any) -> Any:
        raise OSError("offline fixture")

    monkeypatch.setattr("hub.command_center.urlopen", offline)
    monkeypatch.setattr("hub.command_center.resolve_cli", lambda _binary: None)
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
    monkeypatch.setattr(
        CommandCenter,
        "ask_ollama",
        lambda _self, _prompt, _summary, _history: ("No action taken.", "fixture"),
    )

    with serve(tmp_path) as handle:
        rt = handle.runtime
        state_dir = Path(rt.hub.store.path).parent

        with pytest.raises(RedAlertDenied):
            rt.red_alert.refuse_automated_arm("scheduler")
        assert rt.red_alert.is_armed() is False

        resp, _ = http_request(
            rt,
            "POST",
            "/api/command",
            csrf=rt.csrf,
            payload={"text": "arm red alert sandbox mode", "channel": "text"},
        )
        assert resp.status == 200
        assert rt.red_alert.is_armed() is False

        refused = [e for e in _read_audit(state_dir) if e["event"] == "refused_arm"]
        assert any(e["actor"] == "scheduler" for e in refused)


def test_tool_registries_do_not_reference_red_alert() -> None:
    for rel in (
        "hub/orchestrator/tools.py",
        "hub/control/mcp_server.py",
        "hub/memory/mcp_server.py",
        "hub/memory/tier1_vault.py",
    ):
        text = (REPO / rel).read_text(encoding="utf-8").casefold()
        assert "red_alert" not in text
        assert "red-alert" not in text


# --- Corrupt state handling -------------------------------------------------


@pytest.mark.parametrize(
    "content",
    [
        "{not valid json",
        "[]",
        '"string"',
        json.dumps({"red_alert_sandbox_mode": "true"}),
        json.dumps({"red_alert_sandbox_mode": 1}),
        json.dumps({"red_alert_sandbox_mode": True, "unexpected": 1}),
        json.dumps({"red_alert_sandbox_mode": True, "staging_allowlist": "10.0.0.1"}),
    ],
)
def test_corrupt_state_file_fails_closed_to_off(tmp_path: Path, content: str) -> None:
    state_path = tmp_path / STATE_FILENAME
    state_path.write_text(content, encoding="utf-8")
    ctrl = RedAlertSandboxController(tmp_path)
    status = ctrl.status()
    assert status["red_alert_sandbox_mode"] is False
    assert status["theme"] == "normal"
    assert any(e["event"] == "state_corrupt" for e in _read_audit(tmp_path))


def test_invalid_allowlist_entries_ignored_and_audited(tmp_path: Path) -> None:
    _write_state(
        tmp_path,
        {
            "red_alert_sandbox_mode": True,
            "staging_allowlist": [
                "192.168.10.5",
                "127.1",
                "0x7f000001",
                123,
                "bad host",
                "app.internal",
            ],
        },
    )
    ctrl = RedAlertSandboxController(tmp_path)
    status = ctrl.status()
    assert status["staging_allowlist"] == ["192.168.10.5", "app.internal"]
    corrupt = [e for e in _read_audit(tmp_path) if e["event"] == "state_corrupt"]
    assert len(corrupt) == 4


# --- Target isolation checks ------------------------------------------------


def test_targets_denied_when_disarmed(tmp_path: Path) -> None:
    ctrl = RedAlertSandboxController(tmp_path)
    decision = ctrl.check_target("http://localhost:8742/")
    assert decision.allowed is False
    assert decision.reason == "sandbox mode is not armed"
    audit = _read_audit(tmp_path)
    assert audit[-1]["event"] == "target_blocked"


@pytest.mark.parametrize(
    "target",
    [
        "localhost",
        "LOCALHOST.",
        "localhost:8742",
        "127.0.0.1",
        "127.0.0.42:9000",
        "::1",
        "[::1]:8742",
        "::ffff:127.0.0.1",
        "http://localhost:8742/",
        "https://127.0.0.1:8443/health",
    ],
)
def test_loopback_targets_allowed_when_armed(tmp_path: Path, target: str) -> None:
    ctrl = RedAlertSandboxController(tmp_path)
    _arm(ctrl)
    decision = ctrl.check_target(target)
    assert decision.allowed is True, f"expected allow for {target}: {decision}"


@pytest.mark.parametrize(
    "target",
    [
        "192.168.1.1",
        "10.0.0.5",
        "172.16.0.1",
        "169.254.169.254",
        "0.0.0.0",
        "fc00::1",
        "fe80::1",
        "::",
        "100.64.0.1",
        "100.100.100.100",
        "::ffff:100.64.0.1",
        "device.ts.net",
        "ts.net",
        "8.8.8.8",
        "example.com",
        "http://example.com/",
        "staging.internal",
        "2130706433",
        "0x7f000001",
        "0177.0.0.1",
        "127.1",
        "http://2130706433/",
        "http://0x7f000001/",
        "http://0177.0.0.1/",
        "http://127.1/",
        "http://user:pass@localhost:8742/",
        "file:///etc/passwd",
        "gopher://127.0.0.1:70/",
        "ftp://localhost/",
        "mailto:owner@example.com",
    ],
)
def test_blocked_network_targets_and_schemes(tmp_path: Path, target: str) -> None:
    ctrl = RedAlertSandboxController(tmp_path)
    _arm(ctrl)
    decision = ctrl.check_target(target)
    assert decision.allowed is False, f"expected block for {target}: {decision}"


def test_staging_allowlist_allows_private_only_never_tailscale_or_public(
    tmp_path: Path,
) -> None:
    _write_state(
        tmp_path,
        {
            "red_alert_sandbox_mode": True,
            "staging_allowlist": [
                "192.168.10.0/24",
                "10.0.0.5",
                "staging.internal",
                "100.64.0.1",
                "100.100.100.100",
                "foo.ts.net",
                "8.8.8.8",
                "example.com",
                "fd7a:115c:a1e0::/48",
            ],
        },
    )
    ctrl = RedAlertSandboxController(tmp_path)
    assert ctrl.check_target("192.168.10.42").allowed is True
    assert ctrl.check_target("http://10.0.0.5:8080/api").allowed is True
    assert ctrl.check_target("http://staging.internal/").allowed is True

    # Hard-blocked even when explicitly listed in staging_allowlist
    for blocked in (
        "100.64.0.1",
        "100.100.100.100",
        "::ffff:100.64.0.1",
        "foo.ts.net",
        "http://foo.ts.net/",
        "8.8.8.8",
        "example.com",
        "https://example.com/",
        "fd7a:115c:a1e0::1",
        "http://[fd7a:115c:a1e0::1234]/",
    ):
        decision = ctrl.check_target(blocked)
        assert decision.allowed is False, f"expected hard-block for {blocked}"


def test_filesystem_isolation_and_read_only_workspace(tmp_path: Path) -> None:
    ctrl = RedAlertSandboxController(tmp_path)
    _arm(ctrl)
    workspace = tmp_path / WORKSPACE_DIRNAME
    workspace.mkdir()
    sample = workspace / "fixture.txt"
    sample.write_text("ok", encoding="utf-8")

    # Workspace read allowed, write denied
    assert ctrl.check_target(str(sample), access="read").allowed is True
    write_decision = ctrl.check_target(str(sample), access="write")
    assert write_decision.allowed is False
    assert "read-only" in write_decision.reason

    # Traversal escape blocked
    escape = str(workspace / ".." / "red_alert_sandbox.json")
    assert ctrl.check_target(escape, access="read").allowed is False

    # UNC and Windows device paths blocked
    for unc in (r"\\server\share\file.txt", r"\\?\C:\Windows\System32", r"\\.\PIPE\x"):
        assert ctrl.check_target(unc).allowed is False

    # Personal, wallet, and browser profile paths under Path.home() blocked
    home = Path.home()
    personal_paths = [
        home / "Documents" / "note.txt",
        home / "Desktop" / "item.txt",
        home / "Downloads" / "archive.zip",
        home / ".ssh" / "config",
        home / ".aws" / "config",
        home / ".gnupg" / "pubring.kbx",
        home / "Exodus" / "wallet.dat",
        home / ".bitcoin" / "wallet.dat",
        home / "AppData" / "Local" / "Google" / "Chrome" / "User Data" / "Default",
        home / "AppData" / "Local" / "Microsoft" / "Edge" / "User Data" / "Default",
        home / ".config" / "google-chrome" / "Default",
        home / ".mozilla" / "firefox",
    ]
    for path in personal_paths:
        assert ctrl.check_target(str(path)).allowed is False, f"expected block: {path}"

    # NTFS alternate data streams cannot hide content behind a workspace file
    for stream in (
        str(sample) + ":hidden",
        str(sample) + "::$DATA",
        str(workspace / "notes.txt") + ":$DATA",
    ):
        decision = ctrl.check_target(stream, access="read")
        assert decision.allowed is False, f"expected block for {stream}"
        assert "alternate data stream" in decision.reason

    # Secret / env / key / vault names blocked even inside the workspace
    for secret_name in (
        ".env",
        ".env.local",
        "server.pem",
        "private.key",
        "id_rsa",
        "id_rsa.pub",
        "credentials.json",
        "secrets.toml",
        "vault.db",
    ):
        assert ctrl.check_target(str(workspace / secret_name)).allowed is False, (
            f"expected block for {secret_name}"
        )


def test_audit_log_records_events_and_truncates_and_redacts(tmp_path: Path) -> None:
    ctrl = RedAlertSandboxController(tmp_path)
    _arm(ctrl)
    ctrl.check_target("http://localhost:8742/")
    long_url = "http://user:supersecret@example.com/" + ("a" * 300)
    ctrl.check_target(long_url)
    ctrl.disarm_from_dashboard({"source": "dashboard"})

    records = _read_audit(tmp_path)
    events = [r["event"] for r in records]
    assert events == ["arm", "target_allowed", "target_blocked", "disarm"]
    for rec in records:
        assert set(rec) == {"timestamp", "event", "actor", "detail"}
    blocked_target = records[2]["detail"]["target"]
    assert len(blocked_target) <= 200
    assert "supersecret" not in blocked_target
    assert "[redacted]@" in blocked_target


# --- Dashboard HTML, JS asset, and CSS theme rules --------------------------


def test_dashboard_serves_banner_script_and_red_alert_css(tmp_path: Path) -> None:
    with serve(tmp_path) as handle:
        rt = handle.runtime

        resp, raw_html = http_request(rt, "GET", "/")
        assert resp.status == 200
        page = html.unescape(raw_html.decode("utf-8"))
        assert BANNER_TEXT in page
        assert "DISARM & RETURN TO NORMAL" in page
        assert 'src="/red_alert_controls.js"' in page

        resp, raw_js = http_request(rt, "GET", "/red_alert_controls.js")
        assert resp.status == 200
        assert resp.getheader("Content-Type").startswith("text/javascript")
        assert b"createRedAlertControls" in raw_js

        resp, raw_css = http_request(rt, "GET", "/command_center.css")
        assert resp.status == 200
        css = raw_css.decode("utf-8")
        assert "html.red-alert-sandbox" in css
        assert "html.red-alert-sandbox[data-theme]" in css
        assert ".red-alert-banner" in css


def test_no_personal_identifiers_in_created_files() -> None:
    assert sys.version_info >= (3, 12)
    created = (
        REPO / "hub" / "control" / "red_alert_sandbox.py",
        REPO / "dashboard" / "red_alert_controls.js",
        REPO / "dashboard" / "tests" / "red_alert_controls.test.js",
        REPO / "tests" / "test_red_alert_sandbox.py",
        REPO / "docs" / "RED_ALERT_SANDBOX.md",
    )
    # Built from fragments so this test file does not match its own patterns.
    forbidden = ("mc" + "int", "mc" + "inturff")
    for path in created:
        text = path.read_text(encoding="utf-8")
        assert "TO" + "DO" not in text
        assert "FI" + "XME" not in text
        lowered = text.casefold()
        for needle in forbidden:
            assert needle not in lowered, f"personal identifier in {path.name}"
        assert not re.search(r"[A-Za-z]:[\/]+Users[\/]", text), path.name
