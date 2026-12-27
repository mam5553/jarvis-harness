"""Opt-in loopback-only owner dashboard. Importing this module starts nothing."""

from base64 import b64encode
from hashlib import sha256
from html import escape
from hmac import compare_digest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import re
from secrets import token_urlsafe
from urllib.parse import parse_qs

from hub.orchestrator.schemas import encode
from hub.security.approvals import ApprovalDenied


def render(data, csrf):
    def form(route, body):
        return f'<form method="post" action="{route}"><input type="hidden" name="csrf" value="{csrf}">{body}</form>'

    def section(title, value):
        return f"<section><h2>{title}</h2><pre>{escape(encode(value))}</pre></section>"

    approvals = (
        "".join(
            section("Approval", item)
            + form(
                "/approve",
                f'<input type="hidden" name="id" value="{escape(item["id"], quote=True)}"><button>Approve this action</button>',
            )
            for item in data["approval_queue"]
        )
        or "<p>No pending approvals</p>"
    )
    providers = ""
    for name, entry in data["providers"].items():
        name = escape(name, quote=True)
        percent = entry["percent"]
        providers += form(
            "/allocation",
            f'<label>{name} <input type="range" name="percent" min="0" max="100" step="1" value="{percent}"><output>{percent}%</output></label>'
            f'<input type="hidden" name="provider" value="{name}"><button>Save allocation</button>',
        )
        providers += f"<pre>{escape(encode(entry['windows']))}</pre>"
        providers += "".join(
            f"<p>{escape(warning)}</p>" for warning in entry["warnings"]
        )
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Jarvis briefing</title><style>
body{{font:16px system-ui;background:#101820;color:#e5edf2;max-width:760px;margin:auto;padding:1rem}}
section,form{{background:#1e303d;padding:1rem;border-radius:.7rem;margin:.8rem 0}}
pre{{white-space:pre-wrap;overflow-wrap:anywhere;font:inherit}} label{{display:grid;gap:.6rem}}
button{{min-height:44px;padding:.6rem 1rem;margin-top:.6rem}} input[type=range]{{width:100%}}
</style></head><body><h1>Jarvis briefing</h1>
{section("Completed work and evidence", data["completed"])}
<h2>Approval queue</h2>{approvals}
{section("Private reminders and medication alerts", data["private"])}
{section("Home alerts", data["home_alerts"])}
{section("Morning health failures", data["health_failures"]) if data["health_failures"] else ""}
<h2>Provider usage and allocation</h2>{providers}
<script type="module" src="/controls.js"></script></body></html>"""


class Dashboard:
    def __init__(
        self, briefing, authority, *, port=0, host="127.0.0.1", owner_code=None
    ):
        if host != "127.0.0.1":
            raise ValueError("dashboard requires IPv4 loopback")
        briefing.approvals.require_owner(authority)
        self.briefing = briefing
        self.authority = authority
        if owner_code is not None and (
            not isinstance(owner_code, str)
            or re.fullmatch(r"[A-Za-z0-9_-]{32,256}", owner_code) is None
        ):
            raise ValueError("owner token must contain 32-256 URL-safe characters")
        self.owner_code = token_urlsafe(32) if owner_code is None else owner_code
        self.csrf = token_urlsafe(32)
        expected = "Basic " + b64encode(("owner:" + self.owner_code).encode()).decode()
        expected_digest = sha256(expected.encode()).digest()
        dashboard = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def respond(self, status, body="", media="text/html; charset=utf-8"):
                self.send_response(status)
                self.send_header("Content-Type", media)
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; form-action 'self'; frame-ancestors 'none'",
                )
                if status == 401:
                    self.send_header(
                        "WWW-Authenticate", 'Basic realm="Jarvis local owner"'
                    )
                if status == 303:
                    self.send_header("Location", "/")
                self.end_headers()
                self.wfile.write(body.encode())

            def authenticated(self):
                if (
                    self.headers.get("Host")
                    != f"127.0.0.1:{dashboard.server.server_port}"
                ):
                    self.respond(403)
                    return False
                if not compare_digest(
                    sha256(self.headers.get("Authorization", "").encode()).digest(),
                    expected_digest,
                ):
                    self.respond(401)
                    return False
                return True

            def do_GET(self):
                if not self.authenticated():
                    return
                try:
                    if self.path == "/":
                        self.respond(
                            200, render(briefing.snapshot(authority), dashboard.csrf)
                        )
                    elif self.path == "/controls.js":
                        self.respond(
                            200,
                            (
                                Path(__file__).resolve().parents[1]
                                / "dashboard/controls.js"
                            ).read_text(encoding="utf8"),
                            "text/javascript",
                        )
                    else:
                        self.respond(404)
                except Exception:
                    self.respond(503, "Briefing unavailable")

            def do_POST(self):
                if not self.authenticated():
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if not 0 < length <= 4096 or self.headers.get("Transfer-Encoding"):
                        raise ValueError("invalid request size")
                    self.connection.settimeout(5)
                    body = self.rfile.read(length)
                    if len(body) != length:
                        raise ValueError("incomplete request")
                    origin = f"http://127.0.0.1:{dashboard.server.server_port}"
                    if (
                        self.headers.get("Origin") != origin
                        or self.headers.get("Content-Type")
                        != "application/x-www-form-urlencoded"
                    ):
                        self.respond(403)
                        return
                    fields = parse_qs(
                        body.decode(),
                        strict_parsing=True,
                        max_num_fields=3,
                    )
                    if any(len(v) != 1 for v in fields.values()):
                        raise ValueError("duplicate fields")
                    fields = {k: v[0] for k, v in fields.items()}
                    if not compare_digest(
                        fields.pop("csrf", "").encode(), dashboard.csrf.encode()
                    ):
                        self.respond(403)
                        return
                    if self.path == "/approve" and set(fields) == {"id"}:
                        briefing.approve(authority, fields["id"])
                    elif self.path == "/allocation" and set(fields) == {
                        "provider",
                        "percent",
                    }:
                        value = fields["percent"]
                        if value not in {str(i) for i in range(101)}:
                            raise ValueError("invalid percentage")
                        briefing.set_percent(authority, fields["provider"], int(value))
                    else:
                        raise ValueError("unknown operation")
                    self.respond(303)
                except (ValueError, ApprovalDenied):
                    self.respond(400, "Request rejected")
                except Exception:
                    self.respond(503, "Operation unavailable")

        self.server = HTTPServer((host, port), Handler)

    def serve(self):
        self.server.serve_forever()

    def close(self):
        self.server.server_close()
