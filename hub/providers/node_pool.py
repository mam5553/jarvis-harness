"""Local two-node Ollama pool. Importing this module opens no sockets."""

from dataclasses import dataclass
import os
from ipaddress import IPv4Address, IPv4Network
import re
import shutil
from urllib.parse import urlparse

from hub.contracts import Tier
from hub.errors import IntegrationUnavailable
from hub.providers.free_overflow import OverflowPolicyDenied


PRIMARY = "primary-node"
SECONDARY = "secondary-node"
PRIMARY_ROLE = "primary_unified"
SECONDARY_ROLE = "secondary_cuda"
_SIZE = re.compile(r"(\d+(?:\.\d+)?)\s*[bB]\b")
_RFC1918 = (
    IPv4Network("10.0.0.0/8"),
    IPv4Network("172.16.0.0/12"),
    IPv4Network("192.168.0.0/16"),
)
_TAILSCALE = IPv4Network("100.64.0.0/10")
_SEARXNG_ENDPOINT = "http://127.0.0.1:8080"


class NodePoolDenied(RuntimeError):
    """The pool refused a model, tier, or task before any provider call."""


def validate_endpoint(url):
    """Allow loopback, RFC1918, or Tailscale HTTP. Reject public URLs and secrets."""
    if type(url) is not str or not url.strip() or "deepseek" in url.casefold():
        raise ValueError("endpoint denied")
    parts = urlparse(url)
    try:
        port = parts.port
    except ValueError:
        port = None
    host = parts.hostname
    if (
        parts.scheme != "http"
        or host is None
        or port is None
        or not 1 <= port <= 65535
        or parts.username is not None
        or parts.password is not None
        or parts.path not in ("", "/")
        or parts.query
        or parts.fragment
        or parts.params
    ):
        raise ValueError("endpoint must be http without credentials")
    if host == "127.0.0.1":
        return f"http://127.0.0.1:{port}"
    try:
        ip = IPv4Address(host)
    except ValueError as exc:
        raise ValueError("public names and non-IPv4 hosts are denied") from exc
    if any(ip in net for net in _RFC1918) or ip in _TAILSCALE:
        return f"http://{ip}:{port}"
    raise ValueError("public internet URL denied")


def require_private_transport(url):
    """Private-tier prompts stay on loopback unless the peer is allowlisted.

    Non-loopback HTTP to LAN or CGNAT addresses is cleartext. Operators who
    accept that risk for a specific peer list it in
    JARVIS_LAN_NODE_ALLOWLIST as comma-separated IPv4 addresses.
    """
    endpoint = validate_endpoint(url)
    host = urlparse(endpoint).hostname
    if host == "127.0.0.1":
        return endpoint
    allowed = {
        item.strip()
        for item in os.environ.get("JARVIS_LAN_NODE_ALLOWLIST", "").split(",")
        if item.strip()
    }
    if host in allowed:
        return endpoint
    raise ValueError("private-tier endpoint must be loopback or explicitly allowlisted")


def model_billions(model):
    match = _SIZE.search(model)
    return float(match.group(1)) if match else None


@dataclass(frozen=True)
class OllamaNode:
    name: str
    endpoint: str
    role: str
    ram_gb: int
    vram_gb: int
    tags: tuple[str, ...] = ()
    models: tuple[str, ...] = ()
    max_model_billions: int = 14

    def __post_init__(self):
        if self.role not in (PRIMARY_ROLE, SECONDARY_ROLE):
            raise ValueError("invalid node role")
        if (
            type(self.name) is not str
            or not self.name.strip()
            or "deepseek" in self.name.casefold()
        ):
            raise ValueError("invalid node name")
        object.__setattr__(self, "endpoint", validate_endpoint(self.endpoint))
        for seq in (self.tags, self.models):
            if type(seq) is not tuple or any(
                type(item) is not str
                or not item.strip()
                or "deepseek" in item.casefold()
                for item in seq
            ):
                raise ValueError("invalid tags or models")
        for value in (self.ram_gb, self.vram_gb, self.max_model_billions):
            if type(value) is not int or not 0 <= value <= 1024:
                raise ValueError("invalid capacity")


@dataclass(frozen=True)
class RouteDecision:
    kind: str
    node: OllamaNode | None = None
    response: object = None


def default_local_nodes():
    """Primary unified-memory host plus secondary CUDA host.

    Both default endpoints are loopback. Operators can retarget the secondary
    node at a private LAN or Tailscale address; public URLs stay rejected.
    """
    return (
        OllamaNode(
            PRIMARY,
            "http://127.0.0.1:11434",
            PRIMARY_ROLE,
            32,
            32,
            ("unified", "heavy", "moe", "large-context"),
            (),
            30,
        ),
        OllamaNode(
            SECONDARY,
            "http://127.0.0.1:11435",
            SECONDARY_ROLE,
            64,
            6,
            ("cuda", "background"),
            (),
            14,
        ),
    )


def local_stack_hooks():
    """Presence checks for local open-source tools. None of these are required."""

    def binary(name):
        return {"available": shutil.which(name) is not None, "required": False}

    return {
        "ffmpeg": binary("ffmpeg"),
        "playwright": binary("playwright"),
        "voice_local": {
            "whisper": shutil.which("whisper") is not None,
            "kokoro": shutil.which("kokoro") is not None,
            "piper": shutil.which("piper") is not None,
            "required": False,
        },
        "searxng": {
            "enabled": False,
            "endpoint": validate_endpoint(_SEARXNG_ENDPOINT),
            "scope": "loopback-or-private-lan",
            "required": False,
        },
    }


def _prefer_primary(model, task_kind):
    kind = task_kind.casefold()
    if kind in {"heavy", "moe", "large-context", "large_context"}:
        return True
    if kind in {"cuda", "background", "small"}:
        return False
    size = model_billions(model)
    if size is not None:
        return size > 14
    lowered = model.casefold()
    return "moe" in lowered or "heavy" in lowered


def _overflow_enabled(router):
    return router is not None and bool(getattr(router, "enabled", True))


def _offline_probe(_node):
    return False


class NodePool:
    def __init__(self, nodes=None, *, health_probe=None):
        self.nodes = tuple(nodes if nodes is not None else default_local_nodes())
        if len({node.name for node in self.nodes}) != len(self.nodes):
            raise ValueError("duplicate node names")
        if any(type(node) is not OllamaNode for node in self.nodes):
            raise ValueError("OllamaNode required")
        if health_probe is None:
            health_probe = _offline_probe
        if not callable(health_probe):
            raise ValueError("health_probe must be callable")
        self.health_probe = health_probe
        self.health_status = {}
        self.refresh()

    def refresh(self):
        self.health_status = {
            node.name: bool(self.health_probe(node)) for node in self.nodes
        }
        return dict(self.health_status)

    def _node(self, name):
        return next((node for node in self.nodes if node.name == name), None)

    def _supports(self, node, model, billions):
        if node is None or not self.health_status.get(node.name):
            return False
        if billions is not None and billions > node.max_model_billions:
            return False
        if node.models and model.casefold() not in {
            item.casefold() for item in node.models
        }:
            return False
        return True

    def status(self):
        self.refresh()
        return {
            "nodes": [
                {
                    "name": node.name,
                    "role": node.role,
                    "endpoint": node.endpoint,
                    "healthy": bool(self.health_status.get(node.name)),
                    "ram_gb": node.ram_gb,
                    "vram_gb": node.vram_gb,
                    "max_model_billions": node.max_model_billions,
                    "tags": list(node.tags),
                }
                for node in self.nodes
            ]
        }

    def route(
        self,
        model,
        *,
        tier,
        task_kind="general",
        overflow_router=None,
        payload="",
        estimated_tokens=0,
    ):
        """Prefer a healthy local node. External overflow is public-only and optional.

        Private and ops tiers never leave the machine, even when an overflow
        router is wired and no local node is up.
        """
        if type(model) is not str or not model.strip():
            raise NodePoolDenied("invalid model")
        if "deepseek" in model.casefold():
            raise NodePoolDenied("DeepSeek denied")
        if type(task_kind) is not str or not task_kind.strip():
            raise NodePoolDenied("invalid task kind")
        if not isinstance(tier, Tier):
            raise NodePoolDenied("tier required")
        self.refresh()
        size = model_billions(model)
        primary = _prefer_primary(model, task_kind)
        order = (PRIMARY, SECONDARY) if primary else (SECONDARY, PRIMARY)
        needed = size if size is not None else (30 if primary else 14)
        for name in order:
            node = self._node(name)
            if self._supports(node, model, needed):
                return RouteDecision("local", node=node)
        if tier in (Tier.PRIVATE, Tier.OPS):
            raise OverflowPolicyDenied(
                "local nodes unavailable; tier3 overflow blocked"
            )
        if tier is Tier.PUBLIC and _overflow_enabled(overflow_router):
            tokens = estimated_tokens if type(estimated_tokens) is int else 0
            max_tokens = tokens if 1 <= tokens <= 1500 else 100
            return RouteDecision(
                "overflow",
                response=overflow_router.call(payload, tier, max_tokens=max_tokens),
            )
        raise IntegrationUnavailable("no healthy Ollama node")
