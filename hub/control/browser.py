"""Host-bound browser facade over a trusted injected page adapter."""

import re
from urllib.parse import urlsplit
from uuid import uuid4

from hub.orchestrator.schemas import object_fields
from hub.security.firewall import Source
from hub.security.secrets import SecretUnavailable
from .gate import ControlDenied


REF = re.compile(r"e[0-9]{1,4}")
SECRET_SHAPE = re.compile(
    r"(?:sk-|ghp_|AKIA)[A-Za-z0-9_-]{18,}|"
    r"(?i:password|api[_ -]?key|access[_ -]?token)\s*[:=]\s*\S+"
)


def origin_of(url):
    try:
        parsed = urlsplit(url)
        if parsed.username is not None or parsed.password is not None:
            raise ValueError
        return f"{parsed.scheme}://{parsed.netloc}"
    except (ValueError, TypeError):
        raise ControlDenied("invalid browser URL") from None


class BrowserSession:
    # The injected page exposes url, navigate(url), snapshot() -> node list,
    # click(ref), fill(ref,text). Its host must enforce navigation confinement.
    def __init__(self, gate, session_id, page):
        self.gate = gate
        self.session_id = session_id
        self.page = page
        self.refs = set()

    def _check_origin(self, row, url):
        if origin_of(url) != row["origin"]:
            self.refs.clear()
            raise ControlDenied("browser origin denied")

    def navigate(self, url):
        with self.gate.access(self.session_id, "input", "browser") as (_, row):
            self._check_origin(row, url)
            self.refs.clear()
            self.page.navigate(url)
            self._check_origin(row, self.page.url)

    def snapshot(self):
        with self.gate.access(self.session_id, "capture", "browser") as (_, row):
            self.refs.clear()
            self._check_origin(row, self.page.url)
            nodes = self.page.snapshot()
            self._check_origin(row, self.page.url)
            if type(nodes) is not list:
                raise ControlDenied("invalid snapshot")
            refs = set()
            for node in nodes:
                object_fields(node, ("ref", "role", "name"))
                ref = node["ref"]
                if type(ref) is not str or not REF.fullmatch(ref) or ref in refs:
                    raise ControlDenied("invalid snapshot ref")
                if any(type(node[key]) is not str for key in ("role", "name")):
                    raise ControlDenied("invalid snapshot node")
                refs.add(ref)
            result = self.gate.gateway.screen(
                Source.WEB, {"snapshot_id": uuid4().hex, "nodes": nodes}
            )
            self.refs = refs
            return result

    def _check_ref(self, row, ref):
        self._check_origin(row, self.page.url)
        if type(ref) is not str or not REF.fullmatch(ref) or ref not in self.refs:
            raise ControlDenied("unknown snapshot ref")

    def click(self, ref):
        with self.gate.access(self.session_id, "input", "browser") as (_, row):
            self._check_ref(row, ref)
            self.page.click(ref)
            self._check_origin(row, self.page.url)

    def fill(self, ref, text):
        with self.gate.access(self.session_id, "input", "browser") as (_, row):
            self._check_ref(row, ref)
            if type(text) is not str or not 1 <= len(text) <= 200:
                raise ControlDenied("invalid fill text")
            self.gate.gateway.ensure_secret_free(text)
            if SECRET_SHAPE.search(text):
                raise SecretUnavailable("secret exposure blocked")
            self.gate.gateway.screen(Source.TOOL, text)
            self.page.fill(ref, text)
            self._check_origin(row, self.page.url)
