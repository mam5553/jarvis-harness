"""Offline node-pool routing and the read-only local-first doctor."""

import builtins
from contextlib import contextmanager
import json
from pathlib import Path
import os
import re
import socket
import subprocess
import sys

import pytest

from hub.contracts import Tier
from hub.errors import IntegrationUnavailable
from hub.providers import FreeOverflow, OverflowAdapter, OverflowLimit
from hub.providers.free_overflow import OverflowPolicyDenied
from hub.providers.node_pool import (
    PRIMARY,
    PRIMARY_ROLE,
    SECONDARY,
    SECONDARY_ROLE,
    NodePool,
    NodePoolDenied,
    OllamaNode,
    default_local_nodes,
    validate_endpoint,
)
from hub.runtime import OPTIONAL_OVERFLOW
from hub.storage import Store
from scripts.jarvis_doctor import doctor


REPO = Path(__file__).resolve().parents[1]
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
    "local_ollama": "http://127.0.0.1:11434",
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


def make_overflow(store, calls, providers=("google_ai_studio",)):
    def adapter(provider):
        def call(payload, max_tokens):
            calls.append((provider, payload, max_tokens))
            return '{"ok":true}', 20

        model = "fixture:free" if provider == "openrouter" else "fixture"
        return OverflowAdapter(provider, model, _ENDPOINTS[provider], call)

    return FreeOverflow(
        store,
        {provider: adapter(provider) for provider in providers},
        {provider: OverflowLimit(10, 100000, 100, 1000000) for provider in providers},
        providers,
        clock=lambda: 1700000000,
    )


def test_default_preset_matches_hardware():
    nodes = {node.name: node for node in default_local_nodes()}
    assert (nodes[PRIMARY].ram_gb, nodes[PRIMARY].vram_gb) == (32, 32)
    assert nodes[PRIMARY].max_model_billions == 30
    assert "heavy" in nodes[PRIMARY].tags
    assert (nodes[SECONDARY].ram_gb, nodes[SECONDARY].vram_gb) == (64, 6)
    assert nodes[SECONDARY].max_model_billions == 14
    assert "cuda" in nodes[SECONDARY].tags
    pool = NodePool()
    assert {node["name"]: node["healthy"] for node in pool.status()["nodes"]} == {
        PRIMARY: False,
        SECONDARY: False,
    }
    with pytest.raises(IntegrationUnavailable):
        pool.route("llama:7b", tier=Tier.PUBLIC)


@pytest.mark.parametrize(
    "url",
    [
        "https://127.0.0.1:11434",
        "http://localhost:11434",
        "http://0.0.0.0:11434",
        "http://8.8.8.8:11434",
        "http://1.1.1.1:11434",
        "http://172.15.5.5:11434",
        "http://172.32.0.1:11434",
        "http://100.128.0.1:11434",
        "http://11.1.1.1:11434",
        "http://user:secret@127.0.0.1:11434",
        "http://user@10.0.0.8:11434",
        "http://127.0.0.1:11434/deepseek",
        "http://127.0.0.1:11434?x=1",
        "http://[::1]:11434",
        "",
        "http://deepseek.invalid:11434",
    ],
)
def test_rejects_public_credential_and_deepseek_endpoints(url):
    with pytest.raises(ValueError):
        validate_endpoint(url)


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:11434",
        "http://10.1.2.3:11434",
        "http://172.16.0.1:11434",
        "http://172.31.255.254:11434",
        "http://192.168.1.20:11435",
        "http://100.64.0.1:11434",
        "http://100.127.255.254:11434",
    ],
)
def test_accepts_loopback_lan_and_tailscale(url):
    assert validate_endpoint(url) == url


def test_node_rejects_deepseek_metadata():
    with pytest.raises(ValueError):
        OllamaNode("deepseek-node", "http://127.0.0.1:1", PRIMARY_ROLE, 1, 1, (), (), 1)
    with pytest.raises(ValueError):
        OllamaNode(
            PRIMARY, "http://127.0.0.1:1", PRIMARY_ROLE, 1, 1, ("ok",), ("deepseek",), 1
        )


def test_pool_rejects_duplicates_and_bad_probe():
    node = default_local_nodes()[0]
    with pytest.raises(ValueError):
        NodePool((node, node))
    with pytest.raises(ValueError):
        NodePool(health_probe=False)


@pytest.mark.parametrize(
    ("model", "kind", "tier", "healthy", "expected"),
    [
        ("qwen:30b", "heavy", Tier.PRIVATE, frozenset({PRIMARY, SECONDARY}), PRIMARY),
        ("qwen:30b", "moe", Tier.OPS, frozenset({SECONDARY}), None),
        (
            "llama:7b",
            "background",
            Tier.PUBLIC,
            frozenset({PRIMARY, SECONDARY}),
            SECONDARY,
        ),
        ("llama:7b", "cuda", Tier.PUBLIC, frozenset({PRIMARY}), PRIMARY),
        ("llama:14b", "small", Tier.OPS, frozenset({PRIMARY, SECONDARY}), SECONDARY),
        (
            "llama:15b",
            "general",
            Tier.PRIVATE,
            frozenset({PRIMARY, SECONDARY}),
            PRIMARY,
        ),
        (
            "custom-moe",
            "general",
            Tier.PRIVATE,
            frozenset({PRIMARY, SECONDARY}),
            PRIMARY,
        ),
    ],
)
def test_routes_local_first_without_api_keys(model, kind, tier, healthy, expected):
    with without_api_keys():
        pool = NodePool(health_probe=lambda node: node.name in healthy)
        if expected is None:
            with pytest.raises(OverflowPolicyDenied, match="overflow blocked"):
                pool.route(model, tier=tier, task_kind=kind, overflow_router=None)
            return
        decision = pool.route(model, tier=tier, task_kind=kind, overflow_router=None)
    assert decision.kind == "local"
    assert decision.node.name == expected


def test_model_allowlist_fails_over():
    nodes = (
        OllamaNode(
            PRIMARY,
            "http://127.0.0.1:11434",
            PRIMARY_ROLE,
            32,
            32,
            ("unified",),
            (),
            30,
        ),
        OllamaNode(
            SECONDARY,
            "http://127.0.0.1:11435",
            SECONDARY_ROLE,
            64,
            6,
            ("cuda",),
            ("llama:7b",),
            14,
        ),
    )
    pool = NodePool(nodes, health_probe=lambda _node: True)
    assert (
        pool.route("llama:7b", tier=Tier.PUBLIC, task_kind="background").node.name
        == SECONDARY
    )
    assert (
        pool.route("mistral:7b", tier=Tier.PUBLIC, task_kind="background").node.name
        == PRIMARY
    )


def test_heavy_model_fails_over_only_when_secondary_can_hold_it():
    nodes = (
        OllamaNode(
            PRIMARY,
            "http://127.0.0.1:11434",
            PRIMARY_ROLE,
            32,
            32,
            ("unified",),
            (),
            30,
        ),
        OllamaNode(
            SECONDARY,
            "http://192.168.1.9:11434",
            SECONDARY_ROLE,
            64,
            6,
            ("cuda",),
            (),
            30,
        ),
    )
    pool = NodePool(nodes, health_probe=lambda node: node.name == SECONDARY)
    decision = pool.route("mixtral:30b", tier=Tier.PRIVATE, task_kind="moe")
    assert decision.kind == "local"
    assert decision.node.name == SECONDARY


def test_deepseek_model_and_bad_tier_are_denied():
    pool = NodePool(health_probe=lambda _node: True)
    with pytest.raises(NodePoolDenied):
        pool.route("deepseek-r1:7b", tier=Tier.PUBLIC)
    with pytest.raises(NodePoolDenied):
        pool.route("llama:7b", tier="tier3_public")


def test_local_node_wins_over_wired_overflow(tmp_path):
    calls = []
    overflow = make_overflow(Store(tmp_path / "pool.db"), calls)
    pool = NodePool(health_probe=lambda _node: True)
    decision = pool.route(
        "llama:7b",
        tier=Tier.PUBLIC,
        task_kind="background",
        overflow_router=overflow,
        payload="public weather summary",
    )
    assert decision.kind == "local"
    assert decision.node.name == SECONDARY
    assert calls == []


def test_private_and_ops_block_overflow_and_public_can_use_it(tmp_path):
    calls = []
    overflow = make_overflow(Store(tmp_path / "pool.db"), calls)
    pool = NodePool(health_probe=lambda _node: False)
    for tier in (Tier.PRIVATE, Tier.OPS):
        with pytest.raises(OverflowPolicyDenied, match="overflow blocked"):
            pool.route(
                "llama:7b",
                tier=tier,
                overflow_router=overflow,
                payload="public weather summary",
            )
    assert calls == []
    decision = pool.route(
        "llama:7b",
        tier=Tier.PUBLIC,
        overflow_router=overflow,
        payload="public weather summary",
        estimated_tokens=80,
    )
    assert decision.kind == "overflow"
    assert decision.response.provider == "google_ai_studio"
    assert calls == [("google_ai_studio", "public weather summary", 80)]
    with pytest.raises(OverflowPolicyDenied):
        pool.route(
            "llama:7b",
            tier=Tier.PUBLIC,
            overflow_router=overflow,
            payload={"note": "tier1_private"},
        )
    assert len(calls) == 1


def test_disabled_overflow_is_not_called():
    class Disabled:
        enabled = False

        def call(self, *_args, **_kwargs):
            raise AssertionError("disabled overflow called")

    pool = NodePool(health_probe=lambda _node: False)
    with pytest.raises(IntegrationUnavailable):
        pool.route("llama:7b", tier=Tier.PUBLIC, overflow_router=Disabled())
    with pytest.raises(IntegrationUnavailable):
        pool.route("llama:7b", tier=Tier.PUBLIC, overflow_router=None)


def _child_env(extra=None):
    keep = (
        "PATH",
        "SYSTEMROOT",
        "SystemRoot",
        "PATHEXT",
        "COMSPEC",
        "WINDIR",
        "TEMP",
        "TMP",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "PROGRAMW6432",
        "SYSTEMDRIVE",
        "LOCALAPPDATA",
        "APPDATA",
        "USERPROFILE",
    )
    env = {key: os.environ[key] for key in keep if key in os.environ}
    env["PYTHONUTF8"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    if extra:
        env.update(extra)
    return env


def _run_doctor(*args, env):
    return subprocess.run(
        [sys.executable, "scripts/jarvis_doctor.py", *args],
        cwd=REPO,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def test_doctor_never_reads_env_or_echoes_secrets():
    planted = "sk-" + "c" * 24
    original = builtins.open

    def guard(file, *args, **kwargs):
        raw = file if isinstance(file, (str, Path)) else getattr(file, "name", "")
        if Path(str(raw)).name == ".env":
            raise AssertionError("env file opened")
        return original(file, *args, **kwargs)

    builtins.open = guard
    try:
        with without_api_keys():
            os.environ["GROQ_API_KEY"] = planted
            before = (REPO / "config" / "jarvis.toml").stat().st_mtime_ns
            report = doctor(REPO)
            after = (REPO / "config" / "jarvis.toml").stat().st_mtime_ns
    finally:
        builtins.open = original
    assert before == after
    assert report["ready_local_first"] is True
    assert report["zero_api_keys_required"] is True
    assert report["offline_safe"] is True
    assert report["python"]["ok"] is True
    assert report["integration"]["all_disabled"] is True
    assert set(report["integration"]["slots"].values()) == {"disabled"}
    assert set(report["integration"]["providers"].values()) == {"disabled"}
    assert report["ollama_pool"]["ok"] is True
    assert report["optional_bonus_overflow"]["required"] is False
    assert report["optional_bonus_overflow"]["zero_api_keys_required"] is True
    assert report["optional_bonus_overflow"]["default_state"] == "disabled"
    assert report["optional_bonus_overflow"]["classification"] == OPTIONAL_OVERFLOW
    assert report["optional_bonus_overflow"]["providers"] == [
        "google_ai_studio",
        "groq",
        "openrouter",
    ]
    assert report["checks"]["ffmpeg"]["required"] is False
    assert report["checks"]["playwright"]["required"] is False
    assert report["checks"]["voice_local"]["required"] is False
    assert report["checks"]["searxng"]["enabled"] is False
    assert report["checks"]["council_cli"]["codex"]["required"] is False
    assert report["checks"]["council_cli"]["grok"]["required"] is False
    assert planted not in json.dumps(report)


def test_enabled_provider_is_not_local_first_ready(tmp_path):
    source = (REPO / "config" / "jarvis.toml").read_text(encoding="utf-8")
    bad = tmp_path / "providers.toml"
    bad.write_text(
        source.replace("enabled = false", "enabled = true", 1), encoding="utf-8"
    )
    report = doctor(REPO, config_path=bad)
    assert report["ready_local_first"] is False
    assert "enabled" in report["integration"]["providers"].values()
    blob = json.dumps(report)
    assert str(tmp_path) not in blob
    assert "C:\\Users" not in blob
    assert "C:/Users" not in blob


def test_doctor_cli_json_and_text_pass_with_zero_keys():
    planted_key = "sk-" + "d" * 24
    planted_mail = "person" + "@" + "example.test"
    env = _child_env({"GROQ_API_KEY": planted_key, "JARVIS_MAIL": planted_mail})
    profile = os.environ.get("USERPROFILE", "")
    for args in ((), ("--json",)):
        result = _run_doctor(*args, env=env)
        combined = result.stdout + result.stderr
        assert result.returncode == 0
        assert planted_key not in combined
        assert planted_mail not in combined
        assert "deepseek" not in combined.casefold()
        if profile:
            assert profile not in result.stdout
        assert "C:\\Users" not in result.stdout
        assert "C:/Users" not in result.stdout
        urls = re.findall(r"https?://[^\"\\\s]+", result.stdout)
        assert urls
        assert all(item.startswith("http://127.0.0.1:") for item in urls)
        if args == ("--json",):
            report = json.loads(result.stdout)
            assert report["ready_local_first"] is True
            assert report["zero_api_keys_required"] is True
            assert report["optional_bonus_overflow"]["required"] is False
            assert (
                report["optional_bonus_overflow"]["classification"] == OPTIONAL_OVERFLOW
            )
        else:
            assert "ready_local_first: true" in result.stdout
            assert "zero_api_keys_required: true" in result.stdout
            assert OPTIONAL_OVERFLOW in result.stdout
            for word in (
                "ffmpeg",
                "playwright",
                "whisper",
                "kokoro",
                "piper",
                "searxng",
                "codex",
                "grok",
                "ollama",
                "local-first",
            ):
                assert word in result.stdout
