from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from shutil import copyfile
from unittest.mock import patch

from cryptography.fernet import Fernet
import pytest

from hub.briefing import Briefing, LocalBriefingVault, BRIEFING_COMMAND
from hub.contracts import Tier
from hub.dashboard import Dashboard, render
from hub.maintenance import HealthCheck, SandboxOptimizer
from hub.orchestrator.schemas import digest, encode
from hub.resources import Sample
from hub.security.approvals import Action, ApprovalDenied
from hub.stage1a import Hub
from hub.storage import Store


@pytest.fixture
def setup(tmp_path):
    settings = tmp_path / "jarvis.toml"
    copyfile(Path("config/jarvis.toml"), settings)
    owner = object()
    hub = Hub(
        tmp_path / "hub.db",
        settings,
        gateway_options={"owner_authority": owner},
        sensor=lambda: Sample(60, 40),
    )
    briefing = Briefing(hub, settings)
    return briefing, owner


def test_private_briefing_and_receipts(setup):
    briefing, owner = setup
    vault = LocalBriefingVault(briefing.approvals, Fernet.generate_key())
    vault.write(owner, ["Synthetic reminder"], ["Synthetic medication alert"])
    briefing.private_vault = vault
    receipt = {
        "action_id": "a",
        "tool": "fixture",
        "result": {"ok": True},
        "result_hash": digest({"ok": True}),
        "tier": Tier.OPS.value,
    }
    with briefing.store.transaction() as db:
        db.execute(
            "INSERT INTO actions VALUES(?,?,?,?)",
            ("a", "hash", "done", encode(receipt)),
        )
        for ident, evidence, degraded in (
            ("verified", [receipt], False),
            ("false", [], False),
            ("degraded", [receipt], True),
            ("forged", [{**receipt, "result_hash": "bad"}], False),
        ):
            result = {"status": "complete", "degraded": degraded, "receipts": evidence}
            db.execute(
                "INSERT INTO jobs(id,tag,heavy,payload,state,created,result) VALUES(?,?,?,?,?,?,?)",
                (ident, "LOCAL", 0, "{}", "done", 0, encode(result)),
            )
    data = briefing.command(owner, BRIEFING_COMMAND)
    assert [item["job"] for item in data["completed"]] == ["verified"]
    assert data["private"]["medication_alerts"] == ["Synthetic medication alert"]
    with pytest.raises(ApprovalDenied):
        briefing.snapshot(object())
    with pytest.raises(ApprovalDenied):
        vault.read_briefing(object())
    assert not briefing.hub.router.adapters
    assert "Synthetic reminder" in render(data, "fixture")


def test_sliders(setup):
    briefing, owner = setup
    for bad in (-1, 101, True, 1.5, "25"):
        with pytest.raises(ValueError):
            briefing.set_percent(owner, "claude", bad)
    with pytest.raises(ValueError):
        briefing.set_percent(owner, "unknown", 5)
    with pytest.raises(ApprovalDenied):
        briefing.set_percent(object(), "claude", 5)
    briefing.set_percent(owner, "claude", 42)
    hub = Hub(briefing.store.path, briefing.settings_path)
    assert hub.usage.limits["claude"].percent == 42
    assert not hub.router.authorized
    assert briefing.provider_status()["claude"]["warnings"]


def test_dashboard_loopback_and_html(setup):
    briefing, owner = setup
    for host in ("0.0.0.0", "::", "localhost", "192.0.2.1"):
        with pytest.raises(ValueError):
            Dashboard(briefing, owner, host=host)
    with pytest.raises(ApprovalDenied):
        Dashboard(briefing, object())
    with patch("hub.dashboard.HTTPServer") as server:
        dashboard = Dashboard(briefing, owner)
        assert server.call_args.args[0] == ("127.0.0.1", 0)
        dashboard.close()
    html = render(
        {**briefing.snapshot(owner), "home_alerts": ["<script>bad</script>"]}, "fixture"
    )
    assert "&lt;script&gt;" in html
    assert 'name="viewport"' in html
    assert 'type="range"' in html


def test_health_check_owner_time_and_failure_only(setup, tmp_path):
    briefing, owner = setup
    now = datetime(2026, 12, 20, 2, 30)
    calls = []
    check = HealthCheck(
        briefing,
        tmp_path,
        {"adapter": now.timestamp()},
        min_free_bytes=0,
        docker=lambda: calls.append("docker") or False,
        drive_check=lambda _: True,
    )
    ident = check.request(now.date())
    with pytest.raises(ApprovalDenied):
        check.run(ident, now)
    assert calls == []
    briefing.approve(owner, ident)
    with pytest.raises(ApprovalDenied):
        check.run(ident, now.replace(hour=3))
    check.run(ident, now)
    assert calls == ["docker"]
    assert briefing.snapshot(owner, now)["health_failures"] == []
    assert briefing.snapshot(owner, now.replace(hour=8))["health_failures"] == [
        "Docker unavailable"
    ]
    with pytest.raises(ApprovalDenied):
        check.run(ident, now)
    assert briefing.snapshot(owner, now.replace(hour=15))["health_failures"] == []
    tomorrow = now.replace(day=21)
    healthy = HealthCheck(
        briefing,
        tmp_path,
        {"adapter": tomorrow.timestamp()},
        min_free_bytes=0,
        docker=lambda: True,
        drive_check=lambda _: True,
    )
    ident = healthy.request(tomorrow.date())
    briefing.approve(owner, ident)
    healthy.run(ident, tomorrow)
    assert briefing.snapshot(owner, tomorrow.replace(hour=8))["health_failures"] == []
    with briefing.store.transaction() as db:
        assert db.execute("SELECT COUNT(*) FROM usage_ledger").fetchone()[0] == 0


def test_weekly_optimizer_individual_approval(setup):
    briefing, owner = setup
    sunday = datetime(2026, 12, 20)
    candidates = [{"diff": f"diff {i}", "rollback": f"reverse {i}"} for i in range(7)]

    def evaluate(candidate):
        return {
            "candidate_hash": digest(candidate),
            "passed": candidate != candidates[0],
            "checks": ["offline eval"],
        }

    optimizer = SandboxOptimizer(briefing, evaluate)
    with pytest.raises(ApprovalDenied):
        optimizer.propose(object(), candidates, sunday)
    with pytest.raises(ValueError):
        optimizer.propose(owner, candidates, sunday.replace(day=21))
    ids = optimizer.propose(owner, candidates, sunday)
    assert len(ids) == 3
    assert optimizer.propose(owner, candidates, sunday) == []
    items = briefing.snapshot(owner)["approval_queue"]
    assert len(items) == 3
    for item in items:
        assert item["payload"]["rollback"] and item["payload"]["evidence"]["passed"]
    grant = briefing.approve(owner, ids[0])
    with pytest.raises(ApprovalDenied):
        briefing.approve(owner, ids[0])
    with briefing.store.transaction() as db:
        action = Action(**items[0]["action"])
        briefing.approvals.consume(db, action, grant)
    assert len(briefing.snapshot(owner)["approval_queue"]) == 2
    with briefing.store.transaction() as db, pytest.raises(ApprovalDenied):
        briefing.approvals.consume(db, action, grant)


def test_recovery_concurrent_claims_and_false_completion(setup):
    briefing, owner = setup
    dispatcher = briefing.hub.dispatcher
    seconds = [1]
    dispatcher.clock = lambda: seconds[0]
    for ident in ("a", "b"):
        briefing.hub.submit(ident, "fixture", Tier.OPS)
    with ThreadPoolExecutor(max_workers=4) as pool:
        leases = list(pool.map(lambda _: dispatcher.claim(1), range(4)))
    lease = next(item for item in leases if item)
    assert sum(item is not None for item in leases) == 1
    seconds[0] = 3
    dispatcher.store = Store(briefing.store.path)
    assert dispatcher.claim() is None
    dispatcher.recover(lease.id, lease.token, lambda *_: True)
    with pytest.raises(RuntimeError):
        dispatcher.finish(lease, {})
    recovered = dispatcher.claim()
    dispatcher.finish(recovered, {"status": "complete", "receipts": []})
    assert briefing.snapshot(owner)["completed"] == []


def test_integrated_overflow_breaker_and_false_completion(setup):
    from hub.orchestrator.tools import Tool
    from hub.providers import QuotaError

    briefing, owner = setup
    settings = briefing.settings_path
    # Only synthetic adapters are enabled in this temporary test config.
    content = settings.read_text().replace("enabled = false", "enabled = true")
    content = content.replace("tokens = 0", "tokens = 1000000").replace(
        "requests = 0", "requests = 10000"
    )
    settings.write_text(content)
    steps = iter(
        [
            {"kind": "search_tools", "arguments": {"domain": "files", "query": ""}},
            {"kind": "tool", "arguments": {"name": "read", "args": {}}},
            {"kind": "verify", "arguments": {"summary": "fixture done"}},
            {"kind": "tool", "arguments": {"name": "missing", "args": {}}},
            {"kind": "tool", "arguments": {"name": "missing", "args": {}}},
            {"kind": "verify", "arguments": {"summary": "false claim"}},
        ]
    )

    def offline(payload, _):
        if "proposed_summary" in payload:
            return encode(
                {
                    "accepted": True,
                    "summary": "confirmed",
                    "receipt_ids": [r["action_id"] for r in payload["receipts"]],
                }
            ), 20
        return encode(next(steps)), 20

    def exhausted(*_):
        raise QuotaError(300)

    hub = Hub(
        briefing.store.path,
        settings,
        authorized=["claude", "local_ollama"],
        adapters={"claude": exhausted, "local_ollama": offline},
        gateway_options={"owner_authority": owner},
        sensor=lambda: Sample(60, 40),
        read_tools=[
            Tool(
                "read",
                "files",
                "Read",
                frozenset([Tier.OPS]),
                (),
                lambda *_: {"observed": True},
            )
        ],
    )
    actual = Briefing(hub, settings)
    hub.submit("overflow", "fixture", Tier.OPS, ["files"], client_facing=True)
    result = hub.run_next()
    assert result["degraded"] and result["status"] == "needs_owner"
    assert actual.snapshot(owner)["completed"] == []
    hub.submit("breaker", "fixture", Tier.OPS, ["files"])
    assert "circuit breaker" in hub.run_next()["reason"]
    hub.submit("false", "fixture", Tier.OPS, ["files"])
    assert hub.run_next()["status"] == "needs_owner"
    assert actual.snapshot(owner)["completed"] == []


def test_loopback_http_owner_and_csrf(setup):
    from base64 import b64encode
    from http.client import HTTPConnection
    from threading import Thread
    from urllib.parse import urlencode

    briefing, owner = setup
    from secrets import token_urlsafe

    supplied = token_urlsafe(32)
    dashboard = Dashboard(briefing, owner, owner_code=supplied)
    assert dashboard.owner_code == supplied
    worker = Thread(target=dashboard.serve, daemon=True)
    worker.start()
    port = dashboard.server.server_port
    auth = "Basic " + b64encode(("owner:" + dashboard.owner_code).encode()).decode()
    conn = HTTPConnection("127.0.0.1", port, timeout=5)

    def request(method, path, headers=None, body=None):
        conn.request(method, path, body=body, headers=headers or {})
        response = conn.getresponse()
        return response.status, response.read()

    try:
        assert dashboard.server.server_address[0] == "127.0.0.1"
        # A client that advertises a body but never sends it must be rejected
        # before the server attempts to read that body.
        incomplete = HTTPConnection("127.0.0.1", port, timeout=1)
        try:
            incomplete.request("POST", "/allocation", headers={"Content-Length": "100"})
            response = incomplete.getresponse()
            assert response.status == 401
            response.read()
        finally:
            incomplete.close()
        assert request("GET", "/")[0] == 401
        wrong = "Basic " + b64encode(("owner:" + supplied + "x").encode()).decode()
        assert request("GET", "/", {"Authorization": wrong})[0] == 401
        assert (
            request("GET", "/", {"Authorization": auth, "Host": "example.invalid"})[0]
            == 403
        )
        status, page = request("GET", "/", {"Authorization": auth})
        assert status == 200 and b"Jarvis briefing" in page
        headers = {
            "Authorization": auth,
            "Origin": "http://example.invalid",
            "Content-Type": "application/x-www-form-urlencoded",
        }
        body = urlencode({"csrf": dashboard.csrf, "provider": "claude", "percent": 55})
        assert request("POST", "/allocation", headers, body)[0] == 403
        headers["Origin"] = f"http://127.0.0.1:{port}"
        assert request("POST", "/allocation", headers, body)[0] == 303
        assert briefing.provider_status()["claude"]["percent"] == 55
        invalid = urlencode({"csrf": "wrong", "provider": "claude", "percent": 80})
        assert request("POST", "/allocation", headers, invalid)[0] == 403
        assert briefing.provider_status()["claude"]["percent"] == 55
    finally:
        conn.close()
        dashboard.server.shutdown()
        worker.join(timeout=5)
        dashboard.close()


def test_default_sandbox_evaluator(setup, monkeypatch):
    import subprocess
    from hub.maintenance import OfflineSandboxEvaluator

    monkeypatch.setenv("JARVIS_FAKE_TOKEN", "synthetic-fixture")
    real_run = subprocess.run
    environments = []

    def run(*args, **kwargs):
        if "env" in kwargs:
            environments.append(kwargs["env"])
            assert "JARVIS_FAKE_TOKEN" not in kwargs["env"]
        return real_run(*args, **kwargs)

    monkeypatch.setattr(subprocess, "run", run)
    briefing, owner = setup
    optimizer = SandboxOptimizer(briefing)
    source = Path("hub/contracts.py")
    before = source.read_bytes()
    eval_source = Path("evals/runner.py")
    eval_before = eval_source.read_bytes()
    prefix = "--- a/hub/contracts.py\n+++ b/hub/contracts.py\n@@ -23,2 +23,2 @@\n"
    original = (
        '    raise IntegrationUnavailable("All integrations disabled in Stage 0")'
    )
    context = (
        "     # TODO Stage 1: bind only policy-checked adapters behind the gateway.\n"
    )
    candidate = {
        "diff": prefix + context + "-" + original + "\n+" + original + "  # offline\n",
        "rollback": "Reverse the source edit.",
    }
    broken = {
        **candidate,
        "diff": candidate["diff"].replace(original + "  # offline", "    return None"),
    }
    sunday = datetime(2026, 12, 20)
    assert optimizer.propose(owner, [broken], sunday) == []
    assert len(optimizer.propose(owner, [candidate], sunday)) == 1
    evidence = briefing.snapshot(owner)["approval_queue"][0]["payload"]["evidence"]
    assert evidence["candidate_hash"] == digest(candidate)
    assert (
        evidence["passed"]
        and "evals/security/test_default_deny.py" in evidence["checks"]
    )
    assert evidence["passed"] is True
    assert evidence["checks"] == ["git apply --check", *OfflineSandboxEvaluator.checks]
    assert environments
    assert source.read_bytes() == before
    assert eval_source.read_bytes() == eval_before
    forbidden = {
        **candidate,
        "diff": candidate["diff"].replace("hub/contracts.py", "evals/runner.py"),
    }
    assert optimizer.propose(owner, [forbidden], sunday) == []


def test_launcher_import_and_rejects_host(monkeypatch):
    import importlib
    import socket
    import scripts.start_dashboard as launcher

    with patch("hub.dashboard.HTTPServer") as server:
        with patch.object(
            socket, "socket", side_effect=AssertionError("socket on import")
        ):
            importlib.reload(launcher)
        server.assert_not_called()
    with pytest.raises(SystemExit) as error:
        launcher.main(["--host", "0.0.0.0"])
    assert error.value.code == 2
    monkeypatch.setenv("JARVIS_DASHBOARD_TOKEN", " ")
    with pytest.raises(SystemExit) as blank:
        launcher.main([])
    assert blank.value.code == 2


@pytest.mark.parametrize("supplied", [True, False])
def test_launcher_token_and_url(monkeypatch, capsys, supplied):
    from secrets import token_urlsafe
    from scripts.start_dashboard import main

    token = token_urlsafe(32)
    if supplied:
        monkeypatch.setenv("JARVIS_DASHBOARD_TOKEN", token)
    else:
        monkeypatch.delenv("JARVIS_DASHBOARD_TOKEN", raising=False)
    codes = []
    ports = []
    outputs = []
    token_files = []

    def serve(dashboard):
        codes.append(dashboard.owner_code)
        ports.append(dashboard.server.server_port)
        assert dashboard.server.server_address[0] == "127.0.0.1"
        assert dashboard.owner_code
        output = capsys.readouterr().out
        outputs.append(output)
        if not supplied:
            from pathlib import Path

            prefix = "Owner token file: "
            path = Path(
                next(
                    line[len(prefix) :]
                    for line in output.splitlines()
                    if line.startswith(prefix)
                )
            )
            assert path.name == "dashboard_owner_token.txt"
            assert path.read_text(encoding="utf-8") == dashboard.owner_code
            token_files.append(path)

    with patch.object(Dashboard, "serve", serve):
        main([])
    output = "".join(outputs) + capsys.readouterr().out
    assert output.splitlines()[-1] == f"http://127.0.0.1:{ports[0]}"
    assert len(codes) == 1
    if supplied:
        assert codes[0] == token and token not in output
    else:
        assert codes[0] not in output
        assert len(token_files) == 1 and not token_files[0].exists()


@pytest.mark.parametrize("token", ["password", "short", " ", 123, "a" * 257, "!" * 32])
def test_dashboard_rejects_weak_owner_token(setup, token):
    briefing, owner = setup
    with pytest.raises(ValueError, match="owner token"):
        Dashboard(briefing, owner, owner_code=token)
