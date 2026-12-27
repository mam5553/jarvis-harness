"""Offline free overflow routing and persisted quota invariants."""

import socket
from concurrent.futures import ThreadPoolExecutor

import pytest

from hub.contracts import Tier
from hub.providers import (
    FreeOverflow,
    OverflowAdapter,
    OverflowDeferred,
    OverflowLimit,
    OverflowPolicyDenied,
    QuotaError,
)
from hub.storage import Store

ENDPOINTS = {
    "google_ai_studio": "https://generativelanguage.googleapis.com",
    "groq": "https://api.groq.com",
    "openrouter": "https://openrouter.ai",
    "local_ollama": "http://127.0.0.1:11434",
}


@pytest.fixture
def state(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("unexpected socket")

    for name in ("socket", "create_connection", "getaddrinfo"):
        monkeypatch.setattr(socket, name, forbidden)
    return Store(tmp_path / "overflow.db"), [10000], []


def router(
    state, providers=("google_ai_studio",), limit=None, failure=None, authorized=None
):
    store, now, calls = state

    def adapter(provider):
        def call(payload, max_tokens):
            calls.append(provider)
            if failure and provider != "local_ollama":
                raise failure
            return '{"ok":true}', 20

        return OverflowAdapter(
            provider,
            "fixture:free" if provider == "openrouter" else "fixture",
            ENDPOINTS[provider],
            call,
        )

    return FreeOverflow(
        store,
        {p: adapter(p) for p in providers},
        {p: limit or OverflowLimit(10, 100000, 100, 1000000) for p in providers},
        providers if authorized is None else authorized,
        clock=lambda: now[0],
    )


@pytest.mark.parametrize("tier", [Tier.PRIVATE, Tier.OPS, "tier3_public"])
def test_non_public_tier_denied(state, tier):
    with pytest.raises(OverflowPolicyDenied):
        router(state).call({"task": "public weather summary"}, tier)
    assert state[2] == []


@pytest.mark.parametrize("provider", ["google_ai_studio", "groq", "openrouter"])
def test_allowed_providers(state, provider):
    response = router(state, (provider,)).call(
        {"task": "public weather summary"}, Tier.PUBLIC
    )
    assert response.provider == provider
    assert response.value == {"ok": True}
    assert state[2] == [provider]


@pytest.mark.parametrize(
    "provider,model,endpoint",
    [
        ("deepseek", "fixture", "https://example.test"),
        ("deepseek_direct", "fixture", "https://example.test"),
        ("groq", "DeepSeek-model", ENDPOINTS["groq"]),
        ("groq", "fixture", "https://deepseek.example.test"),
        ("openrouter", "paid-model", ENDPOINTS["openrouter"]),
    ],
)
def test_denied_provider_metadata(provider, model, endpoint):
    with pytest.raises(OverflowPolicyDenied):
        OverflowAdapter(provider, model, endpoint, lambda *_: None)


@pytest.mark.parametrize(
    "payload",
    [
        {"password": "fixture words"},
        {"note": "tier1_private"},
        {"task": "client records"},
        {"task": "financial data"},
        {"note": "fixture@example.test"},
        {"task": "medical_fixture"},
        {"note": "vault:voice_vendor"},
        {"note": "tier2_ops"},
    ],
)
def test_sensitive_payload_denied(state, payload):
    with pytest.raises(OverflowPolicyDenied):
        router(state).call(payload, Tier.PUBLIC)
    assert not state[2]


def test_rate_caps_persist_and_roll_over(state):
    limit = OverflowLimit(1, 10000, 2, 10000)
    first = router(state, limit=limit)
    with state[0].transaction() as db:
        caps = db.execute("SELECT rpm,tpm,rpd,tpd FROM free_overflow_limits").fetchone()
        assert tuple(caps) == (1, 10000, 2, 10000)
    first.call("public summary", Tier.PUBLIC, max_tokens=100)
    with pytest.raises(OverflowDeferred):
        router(state, limit=limit).call("public summary", Tier.PUBLIC, max_tokens=100)
    state[1][0] += 61
    first.call("public summary", Tier.PUBLIC, max_tokens=100)
    state[1][0] += 61
    with pytest.raises(OverflowDeferred):
        first.call("public summary", Tier.PUBLIC, max_tokens=100)
    state[1][0] = 86400
    first.call("public summary", Tier.PUBLIC, max_tokens=100)
    assert len(state[2]) == 3


@pytest.mark.parametrize(
    "limit", [OverflowLimit(5, 100, 5, 10000), OverflowLimit(5, 10000, 5, 100)]
)
def test_token_caps(state, limit):
    with pytest.raises(OverflowDeferred):
        router(state, limit=limit).call("public summary", Tier.PUBLIC, max_tokens=100)
    assert not state[2]


def test_concurrent_request_caps(state):
    overflow = router(state, limit=OverflowLimit(1, 10000, 10, 10000))

    def run(_):
        try:
            return overflow.call("public summary", Tier.PUBLIC, max_tokens=100).provider
        except OverflowDeferred:
            return "deferred"

    with ThreadPoolExecutor(max_workers=4) as pool:
        outcomes = list(pool.map(run, range(4)))
    assert outcomes.count("google_ai_studio") == 1
    assert outcomes.count("deferred") == 3


def test_quota_breaker_fallback_and_deferral(state):
    providers = ("google_ai_studio", "local_ollama")
    overflow = router(state, providers, failure=QuotaError(600))
    assert overflow.call("public summary", Tier.PUBLIC).provider == "local_ollama"
    assert state[2] == list(providers)
    assert (
        router(state, providers).call("public summary", Tier.PUBLIC).provider
        == "local_ollama"
    )
    with pytest.raises(OverflowDeferred):
        router(state, providers, authorized=("google_ai_studio",)).call(
            "public summary", Tier.PUBLIC
        )
    state[1][0] += 601
    assert (
        router(state, providers).call("public summary", Tier.PUBLIC).provider
        == "google_ai_studio"
    )


def test_repeated_failures_trip(state):
    overflow = router(state, failure=RuntimeError("fixture failure"))
    for _ in range(3):
        with pytest.raises(OverflowDeferred):
            overflow.call("public summary", Tier.PUBLIC)
    assert state[2] == ["google_ai_studio"] * 2
    with state[0].transaction() as db:
        assert (
            db.execute("SELECT failures,until FROM free_overflow_breaker").fetchone()[0]
            == 2
        )


def test_direct_provider_override_denied(state):
    with pytest.raises(OverflowPolicyDenied):
        router(state).call("public summary", Tier.PUBLIC, provider="deepseek_direct")
    assert not state[2]
