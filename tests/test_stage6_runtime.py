"""Loopback runtime boot, status, and kill-switch tests with no external API keys."""

from base64 import b64encode
from contextlib import contextmanager
from hashlib import sha256
from http.client import HTTPConnection
import json
from pathlib import Path
import os
import socket
import threading
from urllib.parse import urlencode

from cryptography.fernet import Fernet
import pytest

from hub.briefing import Briefing, LocalBriefingVault
from hub.contracts import Tier
from hub.control.gate import DesktopGate
from hub.orchestrator.schemas import encode
from hub.providers import FreeOverflow, OverflowAdapter, OverflowLimit
from hub.providers.node_pool import NodePool
from hub.runtime import OPTIONAL_OVERFLOW, RuntimeServer
from hub.stage1a import Hub
from modules.revenue.ledger import Ledger


REPO = Path(__file__).resolve().parents[1]
SETTINGS = REPO / "config" / "jarvis.toml"
_KEY_NAMES = (
    "OPENAI_API_KEY",
    "GROQ_API_KEY",
    "GOOGLE_API_KEY",
    "GEMINI_API_KEY",
    "OPENROUTER_API_KEY",
    "ANTHROPIC_API_KEY",
    "AI_STUDIO_API_KEY",
    "DEEPSEEK_API_KEY",
)
_ENDPOINTS = {
    "google_ai_studio": "https://generativelanguage.googleapis.com",
    "groq": "https://api.groq.com",
    "openrouter": "https://openrouter.ai",
}


def _require_loopback(address):
    host = address[0] if isinstance(address, tuple) else address
    if isinstance(host, bytes):
        host = host.decode("ascii", "replace")
    if host not in {"127.0.0.1", "::1"}:
        raise OSError("non-loopback socket denied")


@pytest.fixture(autouse=True)
def poison_non_loopback_sockets():
    real_socket = socket.socket
    real_create = socket.create_connection
    real_lookup = socket.getaddrinfo

    class LoopbackSocket(real_socket):
        def connect(self, address):
            _require_loopback(address)
            return super().connect(address)

        def connect_ex(self, address):
            _require_loopback(address)
            return super().connect_ex(address)

    def create_connection(address, *args, **kwargs):
        _require_loopback(address)
        return real_create(address, *args, **kwargs)

    def getaddrinfo(host, port, *args, **kwargs):
        check = host.decode("ascii", "replace") if isinstance(host, bytes) else host
        if check not in {None, "", "127.0.0.1", "::1"}:
            raise OSError("non-loopback lookup denied")
        return real_lookup(host, port, *args, **kwargs)

    socket.socket = LoopbackSocket
    socket.create_connection = create_connection
    socket.getaddrinfo = getaddrinfo
    try:
        yield
    finally:
        socket.socket = real_socket
        socket.create_connection = real_create
        socket.getaddrinfo = real_lookup


@contextmanager
def without_api_keys():
    saved = {name: os.environ.pop(name) for name in _KEY_NAMES if name in os.environ}
    try:
        yield
    finally:
        for name in _KEY_NAMES:
            os.environ.pop(name, None)
        os.environ.update(saved)


class Revoker:
    def __init__(self):
        self.calls = []

    def close_capture(self):
        self.calls.append("capture")

    def close_input(self):
        self.calls.append("input")


class Handle:
    def __init__(
        self, runtime, thread, owner, hub, briefing, gate, ledger, pool, revoker
    ):
        self.runtime = runtime
        self.thread = thread
        self.owner = owner
        self.hub = hub
        self.briefing = briefing
        self.gate = gate
        self.ledger = ledger
        self.pool = pool
        self.revoker = revoker

    def stop(self):
        self.runtime.close()
        self.thread.join(5)
        if self.thread.is_alive():
            raise AssertionError("runtime thread still running")


def make_overflow(store):
    def call(payload, max_tokens):
        return '{"ok":true}', 20

    provider = "google_ai_studio"
    router = FreeOverflow(
        store,
        {
            provider: OverflowAdapter(
                provider,
                "fixture",
                _ENDPOINTS[provider],
                call,
            )
        },
        {provider: OverflowLimit(10, 100000, 100, 1000000)},
        (provider,),
        clock=lambda: 1700000000,
    )
    router.call("public weather summary", Tier.PUBLIC, max_tokens=100)
    return router


def start(tmp_path, *, prepare=None, reminders=None, probe=None):
    owner = object()
    hub = Hub(
        tmp_path / "runtime.db",
        SETTINGS,
        gateway_options={"owner_authority": owner, "clock": lambda: 1000},
    )
    overflow = prepare(hub) if prepare else None
    vault = None
    if reminders is not None:
        vault = LocalBriefingVault(hub.gateway.approvals, Fernet.generate_key())
        vault.write(owner, reminders[0], reminders[1])
    briefing = Briefing(hub, SETTINGS, private_vault=vault)
    revoker = Revoker()
    gate = DesktopGate(hub.gateway, revoker)
    ledger = Ledger(hub.gateway)
    pool = NodePool(health_probe=probe or (lambda _node: True))
    runtime = RuntimeServer(
        hub,
        briefing,
        gate,
        ledger,
        pool,
        authority=owner,
        owner_code="stage6-local-owner-fixture-0123456789abcdef",
        overflow_router=overflow,
        repo_root=REPO,
    )
    thread = threading.Thread(target=runtime.serve, name="stage6-runtime", daemon=True)
    thread.start()
    return Handle(runtime, thread, owner, hub, briefing, gate, ledger, pool, revoker)


@contextmanager
def serve(tmp_path, **options):
    handle = start(tmp_path, **options)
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
    form=None,
    headers=None,
):
    conn = HTTPConnection("127.0.0.1", runtime.server.server_port, timeout=5)
    headers = {} if headers is None else dict(headers)
    if host is not None:
        headers["Host"] = host
    if auth is True:
        token = b64encode(("owner:" + runtime.owner_code).encode()).decode()
        headers["Authorization"] = "Basic " + token
    elif isinstance(auth, str):
        headers["Authorization"] = auth
    body = None
    if csrf is not None:
        headers["X-CSRF-Token"] = csrf
    if payload is not None:
        body = encode(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    elif form is not None:
        body = urlencode(form).encode("utf-8")
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    conn.request(method, path, body=body, headers=headers)
    response = conn.getresponse()
    raw = response.read()
    conn.close()
    return response, raw


def assert_secure(response):
    assert response.getheader("Cache-Control") == "no-store"
    assert response.getheader("X-Content-Type-Options") == "nosniff"
    assert response.getheader("X-Frame-Options") == "DENY"
    assert response.getheader("Referrer-Policy") == "no-referrer"
    policy = response.getheader("Content-Security-Policy")
    assert policy and "default-src" in policy and "frame-ancestors" in policy
    assert response.getheader("Content-Type").startswith("application/json")


def test_poison_blocks_non_loopback():
    with pytest.raises(OSError):
        socket.create_connection(("1.1.1.1", 80), 0.2)


@pytest.mark.parametrize(
    "host",
    [
        "0.0.0.0",
        "localhost",
        "192.168.1.10",
        "10.0.0.2",
        "172.16.0.2",
        "::1",
        "127.0.0.2",
    ],
)
def test_rejects_non_loopback_host(host):
    with pytest.raises(ValueError, match="loopback"):
        RuntimeServer(
            None,
            None,
            None,
            None,
            None,
            authority=object(),
            owner_code="stage6-local-owner-fixture-0123456789abcdef",
            host=host,
        )


def test_auth_host_and_unknown_route(tmp_path):
    with serve(tmp_path) as handle:
        runtime = handle.runtime
        missing, raw = http_request(runtime, "GET", "/api/health", auth=False)
        assert missing.status == 401
        assert_secure(missing)
        assert "Basic" in missing.getheader("WWW-Authenticate")
        assert json.loads(raw)["error"] == "unauthorized"
        wrong = b64encode(b"owner:wrong-code-1").decode()
        bad, _raw = http_request(runtime, "GET", "/api/health", auth="Basic " + wrong)
        assert bad.status == 401
        guest = b64encode(b"guest:stage6-local-owner-fixture-0123456789abcdef").decode()
        guest_resp, _raw = http_request(
            runtime, "GET", "/api/health", auth="Basic " + guest
        )
        assert guest_resp.status == 401
        for prefix in ("localhost", "0.0.0.0", "192.168.0.5"):
            host = prefix + ":" + str(runtime.server.server_port)
            denied, body = http_request(runtime, "GET", "/api/health", host=host)
            assert denied.status == 403
            assert_secure(denied)
            assert json.loads(body)["error"] == "forbidden"
        unknown, body = http_request(runtime, "GET", "/api/missing")
        assert unknown.status == 404
        assert_secure(unknown)
        assert json.loads(body)["error"] == "not found"
        post, body = http_request(runtime, "POST", "/api/missing", payload={})
        assert post.status == 404
        assert json.loads(body)["error"] == "not found"


def test_zero_api_key_boot_reports_sqlite_without_secrets(tmp_path):
    planted = "sk-" + "a" * 24
    other = "ghp_" + "b" * 24
    vault_note = "VAULT-SENTINEL-STAGE6"
    med_note = "MED-SENTINEL-STAGE6"
    job_note = "JOB-SENTINEL-STAGE6"
    health_note = "HEALTH-SENTINEL-STAGE6"
    with without_api_keys():
        os.environ["GROQ_API_KEY"] = planted
        os.environ["OPENAI_API_KEY"] = other
        with serve(tmp_path, reminders=([vault_note], [med_note])) as handle:
            payload = {"item": "queue"}
            action = handle.briefing.new_action("status", "read", payload)
            handle.briefing.queue(action, payload)
            with handle.hub.store.transaction() as db:
                db.execute(
                    "INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?,?)",
                    (
                        "job-stage6",
                        "LOCAL",
                        1,
                        encode({"note": job_note}),
                        "done",
                        1000,
                        None,
                        None,
                        None,
                    ),
                )
                db.execute(
                    "INSERT INTO health_failures VALUES(?,?)",
                    ("2026-12-21", encode([health_note])),
                )
            client = handle.ledger.register_client(
                handle.owner, "Stage Six Client", "active"
            )
            handle.ledger.record(
                handle.owner,
                client,
                "collected",
                100000,
                sha256(b"stage6-payment").hexdigest(),
            )
            handle.gate.on(handle.owner)
            handle.gate.create_session(handle.owner, "desktop")
            raws = []
            parsed = {}
            for path in ("/api/health", "/api/stages", "/api/status"):
                response, raw = http_request(handle.runtime, "GET", path)
                assert response.status == 200
                assert_secure(response)
                text = raw.decode("utf-8")
                raws.append(text)
                parsed[path] = json.loads(text)
            blob = "\n".join(raws)
            for secret in (
                planted,
                other,
                vault_note,
                med_note,
                job_note,
                health_note,
                "Stage Six Client",
                "tier1_private",
                handle.runtime.owner_code,
                handle.runtime.csrf,
                handle.runtime.private_code,
            ):
                assert secret not in blob
            health = parsed["/api/health"]
            assert health["local_first"] is True
            assert health["zero_api_keys_required"] is True
            assert health["offline_safe"] is True
            assert health["sqlite"] == {"integrity": "ok", "ok": True}
            assert health["loopback"]["host"] == "127.0.0.1"
            assert health["loopback"]["bound"] is True
            assert health["loopback"]["port"] == handle.runtime.server.server_port
            assert health["desktop_control_enabled"] is True
            assert health["generation"] == 1
            stages = parsed["/api/stages"]
            assert stages["external_slots_disabled"] is True
            assert stages["zero_api_keys_required"] is True
            assert stages["local_first"] is True
            assert set(stages["slots"].values()) == {"disabled"}
            assert set(stages["providers"].values()) == {"disabled"}
            assert [item["id"] for item in stages["stages"]] == [
                "0",
                "1",
                "2",
                "3",
                "4",
                "5",
                "6",
                "7",
            ]
            assert all(item["ready"] for item in stages["stages"])
            status = parsed["/api/status"]
            assert status["local_first"] is True
            assert status["zero_api_keys_required"] is True
            assert status["offline_safe"] is True
            assert status["briefing"] == {
                "approval_queue": 1,
                "completed_jobs": 1,
                "health_failures": 1,
                "private_status": "sealed",
                "home_status": "unavailable",
            }
            assert status["control"]["desktop_control_enabled"] is True
            assert status["control"]["active_sessions"] == 1
            assert status["control"]["generation"] == 1
            assert "revenue" not in status
            assert status["financials"] == {"private": True, "unlocked": False}
            public_status = json.dumps(status)
            assert "100000" not in public_status
            assert "total_cents" not in public_status
            assert "debt" not in public_status.casefold()
            locked, locked_raw = http_request(
                handle.runtime, "GET", "/api/private/financials"
            )
            assert locked.status == 403
            assert locked.getheader("Cache-Control") == "no-store"
            assert json.loads(locked_raw) == {
                "error": "private_financials_locked",
                "private": True,
                "unlocked": False,
            }
            opened, opened_raw = http_request(
                handle.runtime,
                "GET",
                "/api/private/financials",
                headers={"X-Jarvis-Private-Code": handle.runtime.private_code},
            )
            assert opened.status == 200
            assert opened.getheader("Cache-Control") == "no-store"
            opened_body = json.loads(opened_raw)
            assert opened_body["private"] is True
            assert opened_body["unlocked"] is True
            assert opened_body["financials"] == {
                "total_cents": 100000,
                "reinvestment_unlocked": True,
                "threshold_cents": 100000,
                "entry_count": 1,
            }
            assert handle.runtime.private_code not in opened_raw.decode("utf-8")
            assert {
                node["name"]: node["healthy"] for node in status["node_pool"]["nodes"]
            } == {"primary-node": True, "secondary-node": True}
            stack = status["local_stack"]
            assert stack["ffmpeg"]["required"] is False
            assert stack["playwright"]["required"] is False
            assert stack["voice_local"]["required"] is False
            assert stack["searxng"]["enabled"] is False
            assert stack["searxng"]["required"] is False
            assert status["free_overflow"]["enabled"] is False
            assert status["free_overflow"]["required"] is False
            assert status["free_overflow"]["classification"] == OPTIONAL_OVERFLOW


def test_wired_overflow_quota_is_optional(tmp_path):
    with without_api_keys():
        with serve(tmp_path, prepare=lambda hub: make_overflow(hub.store)) as handle:
            response, raw = http_request(handle.runtime, "GET", "/api/status")
            assert response.status == 200
            status = json.loads(raw)
            overflow = status["free_overflow"]
            assert overflow["enabled"] is True
            assert overflow["required"] is False
            assert overflow["classification"] == OPTIONAL_OVERFLOW
            snap = overflow["providers"]["google_ai_studio"]
            assert snap["minute_requests"] == 1
            assert snap["minute_tokens"] == 20
            assert snap["rpm"] == 10
            assert snap["required"] is False
            assert snap["cooling_down"] is False


def test_kill_requires_csrf_and_revokes_sessions(tmp_path):
    with serve(tmp_path) as handle:
        gate = handle.gate
        gate.on(handle.owner)
        session = gate.create_session(handle.owner, "desktop")
        missing, _raw = http_request(handle.runtime, "POST", "/api/control/kill")
        assert missing.status == 403
        assert_secure(missing)
        assert gate.status() == {"enabled": True, "generation": 1}
        bad, _raw = http_request(
            handle.runtime, "POST", "/api/control/kill", csrf="not-the-token"
        )
        assert bad.status == 403
        with gate.store.transaction() as db:
            row = db.execute(
                "SELECT status FROM control_session WHERE id=?", (session,)
            ).fetchone()
        assert row["status"] == "active"
        ok, raw = http_request(
            handle.runtime,
            "POST",
            "/api/control/kill",
            csrf=handle.runtime.csrf,
        )
        assert ok.status == 200
        assert_secure(ok)
        body = json.loads(raw)
        assert body["killed"] is True
        assert body["desktop_control_enabled"] is False
        assert body["active_sessions"] == 0
        assert body["generation"] == 2
        with gate.store.transaction() as db:
            row = db.execute(
                "SELECT status, revocation_reason FROM control_session"
            ).fetchone()
        assert (row["status"], row["revocation_reason"]) == ("revoked", "kill_switch")
        assert handle.revoker.calls == ["capture", "input"]


def test_kill_accepts_json_and_form_csrf(tmp_path):
    with serve(tmp_path) as handle:
        gate = handle.gate
        gate.on(handle.owner)
        gate.create_session(handle.owner, "desktop")
        first, raw = http_request(
            handle.runtime,
            "POST",
            "/api/control/kill",
            payload={"csrf": handle.runtime.csrf},
        )
        assert first.status == 200
        assert json.loads(raw)["killed"] is True
        gate.on(handle.owner)
        gate.create_session(handle.owner, "voice")
        second, raw = http_request(
            handle.runtime,
            "POST",
            "/api/control/kill",
            form={"csrf": handle.runtime.csrf},
        )
        assert second.status == 200
        assert json.loads(raw)["desktop_control_enabled"] is False
        with gate.store.transaction() as db:
            rows = list(
                db.execute("SELECT status, revocation_reason FROM control_session")
            )
        assert rows
        assert {tuple(row) for row in rows} == {("revoked", "kill_switch")}


def test_clean_shutdown(tmp_path):
    port = None
    with serve(tmp_path) as handle:
        response, _raw = http_request(handle.runtime, "GET", "/api/health")
        assert response.status == 200
        port = handle.runtime.server.server_port
    assert port
    with pytest.raises(OSError):
        conn = HTTPConnection("127.0.0.1", port, timeout=2)
        try:
            conn.request("GET", "/api/health")
        finally:
            conn.close()
