"""Loopback-only operational status API. Importing this module starts nothing."""

from base64 import b64encode
from contextlib import ExitStack, contextmanager
from hashlib import sha256
from html import escape
from hmac import compare_digest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import re
import socket
import threading
import time
import tomllib
from urllib.parse import parse_qs
from secrets import token_urlsafe

from hub.command_center import CommandCenter
from hub.config import load
from hub.control.opensky import OpenskyPanel
from hub.control.opensky_windows import OpenskyWindowsAdapter
from hub.control.red_alert_sandbox import RedAlertSandboxController
from hub.orchestrator.schemas import encode, parse
from hub.providers.local_runner import LocalOllamaRunner
from hub.providers.node_pool import local_stack_hooks
from hub.scheduler import LocalScheduler
from modules.revenue.ledger import reconcile


OPTIONAL_OVERFLOW = "optional / zero-keys-required"
_THRESHOLD_CENTS = 100000
_LABEL = re.compile(r"[a-z0-9_]{1,40}")
_REL = re.compile(r"[A-Za-z0-9_./-]{1,160}")
_OWNER_CODE = re.compile(r"[A-Za-z0-9_-]{32,256}")
STAGE_CATALOG = (
    (
        "0",
        "scaffold",
        (
            "hub/config.py",
            "hub/contracts.py",
            "hub/errors.py",
            "config/jarvis.example.toml",
        ),
    ),
    (
        "1",
        "orchestrator-security-briefing",
        (
            "hub/stage1a.py",
            "hub/security/gateway.py",
            "hub/security/firewall.py",
            "hub/briefing.py",
            "hub/dashboard.py",
        ),
    ),
    (
        "2",
        "memory-devices",
        (
            "hub/memory/policy.py",
            "hub/memory/tier1_vault.py",
            "hub/devices/registry.py",
        ),
    ),
    (
        "3",
        "control",
        (
            "hub/control/gate.py",
            "hub/control/browser.py",
            "hub/control/remote.py",
        ),
    ),
    (
        "4",
        "media",
        (
            "hub/media/pipeline.py",
            "hub/media/rights.py",
            "hub/media/schedule.py",
        ),
    ),
    (
        "5",
        "revenue",
        (
            "modules/revenue/ledger.py",
            "modules/revenue/outreach.py",
            "hub/providers/free_overflow.py",
        ),
    ),
    (
        "6",
        "runtime-operations",
        (
            "hub/runtime.py",
            "hub/providers/node_pool.py",
            "scripts/jarvis_doctor.py",
            "scripts/build_showcase.py",
        ),
    ),
    (
        "7",
        "live-local-activation",
        (
            "hub/providers/local_runner.py",
            "hub/scheduler.py",
        ),
    ),
)


def _label(name):
    if type(name) is str and _LABEL.fullmatch(name):
        return name
    return "rejected"


def collect_integration_state(repo_root, config_path=None):
    """Read slot and provider flags. Values other than disabled/enabled are dropped."""
    repo_root = Path(repo_root)
    slots = {}
    providers = {}
    ok = True
    try:
        example = load(repo_root / "config" / "jarvis.example.toml")
    except (OSError, UnicodeError, ValueError):
        ok = False
        example = None
    if example is not None:
        for name, value in example["slots"].items():
            slots[_label(name)] = "disabled" if value == "disabled" else "other"
    path = (
        Path(config_path)
        if config_path is not None
        else repo_root / "config" / "jarvis.toml"
    )
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError):
        ok = False
        data = {}
    if type(data) is not dict:
        ok = False
        data = {}
    raw_slots = data.get("slots")
    if raw_slots is not None:
        if type(raw_slots) is not dict:
            ok = False
        else:
            for name, value in raw_slots.items():
                state = "disabled" if value == "disabled" else "other"
                slots[_label(name)] = state
                if state != "disabled":
                    ok = False
    raw_providers = data.get("providers")
    if raw_providers is None:
        if config_path is None:
            ok = False
    elif type(raw_providers) is not dict or not raw_providers:
        ok = False
    else:
        for name, entry in raw_providers.items():
            disabled = type(entry) is dict and entry.get("enabled") is False
            state = "disabled" if disabled else "enabled"
            providers[_label(name)] = state
            if state != "disabled":
                ok = False
    if any(value != "disabled" for value in slots.values()):
        ok = False
    all_disabled = bool(
        ok
        and slots
        and providers
        and all(value == "disabled" for value in (*slots.values(), *providers.values()))
    )
    return {
        "ok": all_disabled,
        "all_disabled": all_disabled,
        "slots": slots,
        "providers": providers,
    }


def stage_report(repo_root, config_path=None):
    repo_root = Path(repo_root)
    state = collect_integration_state(repo_root, config_path)
    stages = []
    for ident, name, modules in STAGE_CATALOG:
        ready = state["all_disabled"]
        listed = []
        for module in modules:
            listed.append(module)
            if not _REL.fullmatch(module) or not (repo_root / module).is_file():
                ready = False
        stages.append({"id": ident, "name": name, "ready": ready, "modules": listed})
    return {
        "local_first": True,
        "zero_api_keys_required": True,
        "external_slots_disabled": state["all_disabled"],
        "slots": state["slots"],
        "providers": state["providers"],
        "stages": stages,
    }


def _same(left, right):
    return _digest_same(left, right)


def _digest_same(left, right):
    """Constant-time compare of two strings, including unequal lengths."""
    if type(left) is not str or type(right) is not str:
        return False
    return compare_digest(
        sha256(left.encode("utf-8")).digest(),
        sha256(right.encode("utf-8")).digest(),
    )


def briefing_summary(briefing):
    with briefing.store.transaction() as db:
        queue = db.execute("SELECT count(*) FROM approval_queue").fetchone()[0]
        done = db.execute("SELECT count(*) FROM jobs WHERE state='done'").fetchone()[0]
        failures = db.execute("SELECT count(*) FROM health_failures").fetchone()[0]
    return {
        "approval_queue": queue,
        "completed_jobs": done,
        "health_failures": failures,
        "private_status": "sealed"
        if briefing.private_vault is not None
        else "unavailable",
        "home_status": "configured"
        if briefing.home_alerts is not None
        else "unavailable",
    }


def control_summary(gate):
    status = gate.status()
    with gate.store.transaction() as db:
        active = db.execute(
            "SELECT count(*) FROM control_session WHERE status='active'"
        ).fetchone()[0]
    return {
        "desktop_control_enabled": status["enabled"],
        "generation": status["generation"],
        "active_sessions": active,
    }


def revenue_summary(ledger):
    totals = reconcile(ledger)
    with ledger.store.transaction() as db:
        count = db.execute("SELECT count(*) FROM revenue_ledger").fetchone()[0]
    net = totals["net"]
    return {
        "total_cents": net,
        "reinvestment_unlocked": net >= _THRESHOLD_CENTS,
        "threshold_cents": _THRESHOLD_CENTS,
        "entry_count": count,
    }


def overflow_status(router):
    status = {
        "enabled": False,
        "required": False,
        "optional": True,
        "zero_api_keys_required": True,
        "classification": OPTIONAL_OVERFLOW,
    }
    if router is None or not bool(getattr(router, "enabled", True)):
        return status
    status["enabled"] = True
    clock = getattr(router, "clock", None)
    now = clock() if callable(clock) else time.time()
    providers = {}
    with router.store.transaction() as db:
        rows = db.execute(
            "SELECT provider, rpm, tpm, rpd, tpd FROM free_overflow_limits"
        ).fetchall()
        for row in rows:
            name = row["provider"]
            minute = db.execute(
                """SELECT count(*), coalesce(sum(tokens), 0)
                FROM free_overflow_usage WHERE provider=? AND stamp>=?""",
                (name, now - 60),
            ).fetchone()
            day = db.execute(
                """SELECT count(*), coalesce(sum(tokens), 0)
                FROM free_overflow_usage WHERE provider=? AND stamp>=?""",
                (name, now - (now % 86400)),
            ).fetchone()
            breaker = db.execute(
                "SELECT until FROM free_overflow_breaker WHERE provider=?",
                (name,),
            ).fetchone()
            providers[name] = {
                "rpm": row["rpm"],
                "tpm": row["tpm"],
                "rpd": row["rpd"],
                "tpd": row["tpd"],
                "minute_requests": minute[0],
                "minute_tokens": minute[1],
                "day_requests": day[0],
                "day_tokens": day[1],
                "cooling_down": bool(breaker and breaker["until"] > now),
                "required": False,
            }
    status["providers"] = providers
    return status


def render_runtime_dashboard(csrf):
    template = Path(__file__).resolve().parents[1] / "dashboard" / "command_center.html"
    return template.read_text(encoding="utf-8").replace(
        "{{CSRF}}", escape(csrf, quote=True)
    )


class RuntimeServer:
    """Owner-only status API. The socket is created here, not on import."""

    def __init__(
        self,
        hub,
        briefing,
        gate,
        ledger,
        pool,
        *,
        authority,
        owner_code,
        host="127.0.0.1",
        port=0,
        overflow_router=None,
        repo_root=None,
        runner=None,
        scheduler=None,
        private_code=None,
        scheduler_executor=None,
        opensky_adapter=None,
    ):
        if type(host) is not str or host != "127.0.0.1":
            raise ValueError("runtime requires IPv4 loopback")
        if type(port) is not int or not 0 <= port <= 65535:
            raise ValueError("invalid port")
        if type(owner_code) is not str or not _OWNER_CODE.fullmatch(owner_code):
            raise ValueError("owner code required")
        if authority is None or not all(
            hasattr(obj, attr)
            for obj, attr in (
                (hub, "store"),
                (briefing, "store"),
                (gate, "off"),
                (gate, "status"),
                (ledger, "store"),
                (pool, "status"),
            )
        ):
            raise ValueError("runtime components required")
        self.hub = hub
        self.gateway = hub.gateway
        self.briefing = briefing
        self.gate = gate
        self.ledger = ledger
        self.pool = pool
        self.authority = authority
        self.owner_code = owner_code
        self.overflow = overflow_router
        self.repo_root = (
            Path(repo_root)
            if repo_root is not None
            else Path(__file__).resolve().parents[1]
        )
        self.settings_path = Path(briefing.settings_path)
        if runner is None:
            runner = LocalOllamaRunner(pool=pool)
        self._owns_scheduler = scheduler is None and hub.dispatcher.governor is None
        if private_code is None:
            private_code = token_urlsafe(32)
        if type(private_code) is not str or not _OWNER_CODE.fullmatch(private_code):
            raise ValueError("private code required")
        if scheduler_executor is not None and not callable(scheduler_executor):
            raise ValueError("scheduler executor required")
        if not all(
            callable(getattr(runner, name, None))
            for name in ("status", "set_lite_mode")
        ):
            raise ValueError("runtime components required")
        if scheduler is None:
            scheduler = hub.dispatcher.governor
        if scheduler is None:
            scheduler = LocalScheduler(
                hub.store.path, safety_probe=runner.safety_decision
            )
        if not all(
            callable(getattr(scheduler, name, None))
            for name in (
                "summary",
                "halt_all",
                "pause",
                "resume",
                "set_lite_mode",
                "permits",
                "start",
                "stop",
            )
        ):
            raise ValueError("runtime components required")
        if Path(scheduler.db_path).resolve() != hub.store.path:
            raise ValueError("runtime scheduler requires shared hub database")
        self.runner = runner
        self.scheduler = scheduler
        self.scheduler_executor = scheduler_executor
        self.private_code = private_code
        self.command_center = CommandCenter(self)
        # In-memory only: off by default, and off again after every restart.
        self.opensky = OpenskyPanel(self.gateway)
        self.opensky_adapter = (
            opensky_adapter if opensky_adapter is not None else OpenskyWindowsAdapter()
        )
        self.red_alert = RedAlertSandboxController(Path(self.hub.store.path).parent)
        self.csrf = token_urlsafe(32)
        expected = "Basic " + b64encode(("owner:" + owner_code).encode()).decode()
        runtime = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = 5
            connection_deadline = 10

            def _disconnect(self):
                try:
                    self.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

            def _extend_deadline(self, seconds):
                timer = getattr(self, "_deadline_timer", None)
                if timer is not None:
                    timer.cancel()
                new_timer = threading.Timer(
                    max(self.connection_deadline, seconds), self._disconnect
                )
                new_timer.daemon = True
                self._deadline_timer = new_timer
                new_timer.start()

            def handle(self):
                # Bound socket lifetime despite bytes arriving before each read timeout.
                timer = threading.Timer(self.connection_deadline, self._disconnect)
                timer.daemon = True
                self._deadline_timer = timer
                timer.start()
                try:
                    super().handle()
                finally:
                    active = getattr(self, "_deadline_timer", None)
                    if active is not None:
                        active.cancel()

            def log_message(self, *_args):
                return

            def respond(self, status, payload):
                self.respond_content(status, encode(payload).encode("utf-8"))

            def respond_content(
                self, status, raw, media="application/json; charset=utf-8"
            ):
                self.send_response(status)
                self.send_header("Content-Type", media)
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
                    + (
                        "; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'none'"
                        if media.startswith("text/html")
                        else ""
                    ),
                )
                self.send_header("Connection", "close")
                if status == 401:
                    self.send_header(
                        "WWW-Authenticate", 'Basic realm="Jarvis local owner"'
                    )
                try:
                    self.end_headers()
                    self.wfile.write(raw)
                except OSError:
                    # The client or connection deadline may have closed the socket.
                    self.close_connection = True

            def accepted(self):
                if self.headers.get("Host") != (
                    "127.0.0.1:" + str(runtime.server.server_port)
                ):
                    self.respond(403, {"error": "forbidden"})
                    return False
                if not _same(self.headers.get("Authorization", ""), expected):
                    self.respond(401, {"error": "unauthorized"})
                    return False
                return True

            def read_body(self):
                if self.headers.get("Transfer-Encoding"):
                    raise ValueError("invalid request size")
                raw_length = self.headers.get("Content-Length", "0")
                if not re.fullmatch(r"\d{1,5}", raw_length):
                    raise ValueError("invalid request size")
                length = int(raw_length)
                if length > 8192:
                    raise ValueError("invalid request size")
                if length == 0:
                    return b""
                self.connection.settimeout(5)
                body = self.rfile.read(length)
                if len(body) != length:
                    raise ValueError("incomplete request")
                return body

            def csrf_ok(self, body):
                supplied = []
                header = self.headers.get("X-CSRF-Token")
                if header is not None:
                    supplied.append(header)
                media = (self.headers.get("Content-Type") or "").split(";", 1)[0]
                media = media.strip().casefold()
                if body and media == "application/json":
                    try:
                        data = parse(body.decode("utf-8"))
                    except (UnicodeError, ValueError):
                        return None
                    if type(data) is not dict:
                        return None
                    token = data.get("csrf")
                    if token is not None:
                        if type(token) is not str:
                            return False
                        supplied.append(token)
                elif body and media == "application/x-www-form-urlencoded":
                    try:
                        fields = parse_qs(
                            body.decode("utf-8"),
                            strict_parsing=True,
                            max_num_fields=4,
                            keep_blank_values=True,
                        )
                    except ValueError:
                        return None
                    values = fields.get("csrf", [])
                    if len(values) > 1:
                        return False
                    if values:
                        supplied.append(values[0])
                elif body:
                    return None
                if not supplied:
                    return False
                return all(_same(item, runtime.csrf) for item in supplied)

            def private_code_ok(self):
                supplied = self.headers.get("X-Jarvis-Private-Code")
                if type(supplied) is not str or len(supplied) > 256:
                    supplied = ""
                return _digest_same(supplied, runtime.private_code)

            def do_GET(self):
                if not self.accepted():
                    return
                if (
                    self.path == "/api/private/financials"
                    and not self.private_code_ok()
                ):
                    self.respond(
                        403,
                        {
                            "error": "private_financials_locked",
                            "private": True,
                            "unlocked": False,
                        },
                    )
                    return
                try:
                    if self.path == "/":
                        self.respond_content(
                            200,
                            render_runtime_dashboard(runtime.csrf).encode("utf-8"),
                            "text/html; charset=utf-8",
                        )
                        return
                    if self.path in ("/favicon.svg", "/favicon.ico"):
                        self.respond_content(
                            200,
                            b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#7DD3FC" stroke-width="2"><circle cx="12" cy="12" r="9" stroke="#E6C78E"/><circle cx="12" cy="12" r="4.5"/></svg>',
                            "image/svg+xml",
                        )
                        return
                    if self.path == "/stage11_bg.jpg":
                        backdrop = (
                            Path(__file__).resolve().parents[1]
                            / "dashboard"
                            / "stage11_bg.jpg"
                        )
                        self.respond_content(200, backdrop.read_bytes(), "image/jpeg")
                        return
                    if self.path in (
                        "/mode_controls.js",
                        "/command_center.js",
                        "/command_center.css",
                        "/opensky_controls.js",
                        "/red_alert_controls.js",
                        "/agent_hub.js",
                    ):
                        script = (
                            Path(__file__).resolve().parents[1]
                            / "dashboard"
                            / self.path[1:]
                        )
                        self.respond_content(
                            200,
                            script.read_bytes(),
                            "text/css; charset=utf-8"
                            if self.path.endswith(".css")
                            else "text/javascript; charset=utf-8",
                        )
                        return
                    if self.path == "/api/command-center":
                        payload = runtime.command_center.snapshot()
                    elif self.path == "/api/agent-hub":
                        payload = runtime.command_center.agent_hub.snapshot()
                    elif self.path == "/api/memory":
                        payload = runtime.command_center.memory.snapshot()
                    elif self.path == "/api/tasks":
                        payload = {"tasks": runtime.command_center.tasks.snapshot()}
                    elif self.path == "/api/modules":
                        payload = {"modules": runtime.command_center.load()["modules"]}
                    elif self.path == "/api/health":
                        payload = runtime.health()
                    elif self.path == "/api/stages":
                        payload = runtime.stages()
                    elif self.path == "/api/status":
                        payload = runtime.status()
                    elif self.path == "/api/runner/status":
                        payload = runtime.runner_status()
                    elif self.path == "/api/desktop/status":
                        payload = runtime.gate.status()
                    elif self.path == "/api/opensky/status":
                        payload = runtime.opensky.status()
                    elif self.path == "/api/red-alert/status":
                        payload = runtime.red_alert.status()
                    elif self.path == "/api/private/financials":
                        with runtime.mode_guard():
                            locked = {
                                "error": "private_financials_locked",
                                "private": True,
                                "unlocked": False,
                            }
                            if runtime.runner_status()["lite_mode"]:
                                self.respond(403, locked)
                                return
                            raw = encode(runtime.private_financials()).encode("utf-8")
                            # Recheck after serialization, including components
                            # that cannot provide a coordinated mode guard.
                            if runtime.runner_status()["lite_mode"]:
                                self.respond(403, locked)
                                return
                            self.respond_content(200, raw)
                        return
                    else:
                        self.respond(404, {"error": "not found"})
                        return
                except Exception:
                    self.respond(503, {"error": "unavailable"})
                    return
                self.respond(200, payload)

            def do_PATCH(self):
                self.do_POST()

            def do_DELETE(self):
                self.do_POST()

            def do_POST(self):
                if not self.accepted():
                    return
                try:
                    body = self.read_body()
                except ValueError:
                    self.respond(400, {"error": "bad request"})
                    return
                routes = {
                    "/api/control/kill": runtime.kill,
                    "/api/scheduler/pause": runtime.pause_scheduler,
                    "/api/scheduler/resume": runtime.resume_scheduler,
                    "/api/mode/lite": runtime.enable_lite,
                    "/api/mode/full": runtime.disable_lite,
                    "/api/desktop/on": runtime.desktop_on,
                    "/api/desktop/off": runtime.desktop_off,
                    "/api/opensky/on": runtime.opensky_on,
                    "/api/opensky/off": runtime.opensky_off,
                }
                action = routes.get(self.path)
                center_route = (
                    self.command == "POST"
                    and self.path
                    in (
                        "/api/command",
                        "/api/research",
                        "/api/conversation/clear",
                        "/api/waves/run",
                        "/api/waves/progress",
                        "/api/modules",
                        "/api/memory",
                        "/api/tasks",
                        "/api/prefs",
                        "/api/approvals/decide",
                        "/api/opensky/select",
                        "/api/red-alert/arm",
                        "/api/red-alert/disarm",
                        "/api/agent-hub/select",
                        "/api/agent-hub/message",
                        "/api/agent-hub/activity",
                    )
                    or self.command in ("PATCH", "DELETE")
                    and re.fullmatch(
                        r"/api/(?:modules|tasks)/[a-z0-9-]{1,40}", self.path
                    )
                    or self.command == "DELETE"
                    and re.fullmatch(r"/api/memory/[a-z0-9-]{1,40}", self.path)
                )
                if (action is None and not center_route) or (
                    action is not None and self.command != "POST"
                ):
                    self.respond(404, {"error": "not found"})
                    return
                verdict = self.csrf_ok(body)
                if verdict is None:
                    self.respond(400, {"error": "bad request"})
                    return
                if not verdict:
                    self.respond(403, {"error": "forbidden"})
                    return
                try:
                    if center_route:
                        data = parse(body.decode("utf-8")) if body else {}
                        if type(data) is not dict:
                            raise ValueError("invalid request")
                        data.pop("csrf", None)
                        if self.path in (
                            "/api/command",
                            "/api/research",
                            "/api/agent-hub/message",
                        ):
                            self._extend_deadline(95)
                        self.respond(
                            200,
                            runtime.command_center.mutate(
                                self.command, self.path, data
                            ),
                        )
                    else:
                        self.respond(200, action())
                except (ValueError, TypeError):
                    if center_route:
                        self.respond(400, {"error": "invalid request"})
                    else:
                        self.respond(503, {"error": "unavailable"})
                except Exception:
                    self.respond(503, {"error": "unavailable"})

        try:
            if (
                self.runner.status()["lite_mode"]
                or self.scheduler.summary()["lite_mode"]
            ):
                self.runner.set_lite_mode(True)
                self.scheduler.set_lite_mode(True)
            if self.gateway.stopped():
                self.scheduler.halt_all("kill_switch")

            class _Server(ThreadingHTTPServer):
                daemon_threads = True
                request_queue_size = 64

            self.server = _Server((host, port), Handler)
            if self.server.server_address[0] != "127.0.0.1":
                self.server.server_close()
                raise ValueError("runtime requires IPv4 loopback")
        except Exception:
            if self._owns_scheduler:
                self.scheduler.close()
            raise
        self.hub.dispatcher.governor = scheduler
        self.hub.dispatcher.gateway = self.gateway

    def health(self):
        host, port = self.server.server_address[:2]
        with self.hub.store.transaction() as db:
            row = db.execute("PRAGMA integrity_check").fetchone()
        ok = row is not None and row[0] == "ok"
        control = self.gate.status()
        return {
            "loopback": {"host": host, "port": port, "bound": host == "127.0.0.1"},
            "sqlite": {"integrity": "ok" if ok else "failed", "ok": ok},
            "desktop_control_enabled": control["enabled"],
            "generation": control["generation"],
            "local_first": True,
            "zero_api_keys_required": True,
            "offline_safe": True,
        }

    def stages(self):
        return stage_report(self.repo_root, self.settings_path)

    def status(self):
        return {
            "local_first": True,
            "zero_api_keys_required": True,
            "offline_safe": True,
            "briefing": briefing_summary(self.briefing),
            "control": control_summary(self.gate),
            "gateway_stopped": self.gateway.stopped(),
            "financials": {"private": True, "unlocked": False},
            "node_pool": self.pool.status(),
            "local_stack": local_stack_hooks(),
            "free_overflow": overflow_status(self.overflow),
        }

    def kill(self):
        # Serialize the unified stop with an explicit owner desktop re-enable.
        with self.mode_guard(), self.gate.lock:
            return self._kill()

    def _kill(self):
        self.gateway.approvals.require_owner(self.authority)
        try:
            self.gateway.stop()
        finally:
            try:
                scheduler = self.scheduler.halt_all("kill_switch")
            finally:
                try:
                    self.gate.off(self.authority)
                finally:
                    try:
                        self.opensky.revoke()
                    finally:
                        with self.gate.store.transaction() as db:
                            db.execute(
                                """UPDATE control_session
                                SET status='revoked', revocation_reason='kill_switch'
                                WHERE status='active'"""
                            )
        state = control_summary(self.gate)
        state["killed"] = True
        state["gateway_stopped"] = self.gateway.stopped()
        state["scheduler"] = {
            "halted": scheduler["halted"],
            "halt_reason": scheduler["halt_reason"],
        }
        return state

    def private_financials(self):
        return {
            "private": True,
            "unlocked": True,
            "financials": revenue_summary(self.ledger),
        }

    @contextmanager
    def mode_guard(self):
        with ExitStack() as stack:
            for component in (self.runner, self.scheduler):
                guard = getattr(component, "mode_guard", None)
                if callable(guard):
                    stack.enter_context(guard())
            yield

    def runner_status(self):
        with self.mode_guard():
            runner = self.runner.status()
            scheduler = self.scheduler.summary()
            confirmed_full = (
                runner["lite_mode"] is False and scheduler["lite_mode"] is False
            )
            # Recheck for independently injected components without mode guards.
            runner = self.runner.status()
            scheduler = self.scheduler.summary()
            return {
                "lite_mode": not (
                    confirmed_full
                    and runner["lite_mode"] is False
                    and scheduler["lite_mode"] is False
                ),
                "runner": runner,
                "scheduler": scheduler,
                "gateway_stopped": self.gateway.stopped(),
                "zero_api_keys_required": True,
            }

    def pause_scheduler(self):
        return self.scheduler.pause()

    def resume_scheduler(self):
        with self.mode_guard():
            self.gateway.resume(self.authority)
            return {
                **self.scheduler.resume(),
                "gateway_stopped": self.gateway.stopped(),
            }

    def desktop_on(self):
        with self.gate.lock, self.opensky.lock:
            self.gate.on(self.authority)
            self.opensky.invalidate()
        return self.gate.status()

    def desktop_off(self):
        with self.gate.lock:
            self.gate.off(self.authority)
            self.opensky.revoke()
        return self.gate.status()

    def opensky_on(self):
        return self.opensky.on(self.authority)

    def opensky_off(self):
        return self.opensky.off(self.authority)

    def enable_lite(self):
        with self.mode_guard():
            self.runner.set_lite_mode(True)
            self.scheduler.set_lite_mode(True)
            return self.runner_status()

    def disable_lite(self):
        with self.mode_guard():
            self.runner.set_lite_mode(False)
            self.scheduler.set_lite_mode(False)
            status = self.runner_status()
            return {
                **status,
                "kill_switch_active": bool(
                    status["scheduler"]["halted"] or status["gateway_stopped"]
                ),
            }

    def serve(self):
        if self.scheduler_executor is not None:
            self.scheduler.start(self.scheduler_executor)
        self.server.serve_forever(poll_interval=0.05)

    def close(self):
        closer = threading.Thread(target=self.server.shutdown, daemon=True)
        closer.start()
        closer.join(5)
        self.server.server_close()
        self.scheduler.stop()
        if self._owns_scheduler:
            self.scheduler.close()
            self.hub.dispatcher.governor = None


RuntimeService = RuntimeServer
