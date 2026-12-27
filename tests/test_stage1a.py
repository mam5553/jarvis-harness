import json
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import pytest
from hub.contracts import Tier
from hub.errors import IntegrationUnavailable
from hub.storage import Store
from hub.usage import Usage, Limit, BudgetExhausted
from hub.providers import Router, QuotaError, retry_delay, Response
from hub.dispatcher import Dispatcher
from hub.resources import Sample, ResourceGuard, poll
from hub.orchestrator import Engine, Breaker
from hub.orchestrator.schemas import parse
from hub.orchestrator.spec_compiler import compile_spec
from hub.orchestrator.tools import Tools, Tool
from hub.workers import Workers
from hub.stage1a import Hub, live_evals_enabled


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "isolated.sqlite")


def limits(percent=100):
    return Limit(percent, 100000, 700000, 1000, 7000)


def test_quota_and_concurrency(store):
    usage = Usage(store, {"claude": Limit(10, 1000, 7000, 1000, 1000)})

    def claim(_):
        try:
            return usage.reserve("claude", 10)
        except BudgetExhausted:
            return None

    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(claim, range(20)))
    assert sum(bool(r) for r in results) == 8
    assert usage.meter("claude")["warning"]
    with pytest.raises(BudgetExhausted):
        usage.reserve("claude", 10)
    usage.settle(next(r for r in results if r), 1)
    assert usage.reserve("claude", 10)
    assert sum(x[0] for x in usage.meter("claude")["windows"][::2]) == 162


def test_usage_rollover_and_overrun(store):
    now = [0]
    u = Usage(store, {"local_ollama": Limit(100, 100, 1000, 100, 1000)}, lambda: now[0])
    ident = u.reserve("local_ollama", 70)
    with pytest.raises(BudgetExhausted):
        u.settle(ident, 90)
    assert u.meter("local_ollama")["conserve"]
    now[0] = 86400
    assert u.reserve("local_ollama", 70)
    with pytest.raises(ValueError):
        u.settle(ident, 1)


def test_router_overflow_and_private(store):
    now = [0]
    names = ["claude", "openai", "gemini", "groq", "local_ollama"]
    usage = Usage(store, {n: limits() for n in names}, lambda: now[0])
    called = []

    def quota(payload, cap):
        called.append("claude")
        raise QuotaError("120")

    def respond(name):
        def adapter(payload, cap):
            called.append(name)
            return '{"summary":"ok"}', 30

        return adapter

    router = Router(
        usage, {"claude": quota, **{n: respond(n) for n in names[1:]}}, names
    )
    assert router.call({"task": "demo"}, Tier.PUBLIC).provider == "gemini"
    assert called == ["claude", "gemini"]
    assert (
        router.call({"task": "worker"}, Tier.OPS, worker=True).provider
        == "local_ollama"
    )
    router.call({"task": "demo"}, Tier.PUBLIC)
    assert called.count("claude") == 1
    assert router.call({"task": "private"}, Tier.PRIVATE).provider == "local_ollama"
    now[0] = 121
    router.call({"task": "demo"}, Tier.PUBLIC)
    assert called.count("claude") == 2
    assert retry_delay("Thu, 01 Jan 1970 00:10:00 GMT", 30) == 570
    with pytest.raises(IntegrationUnavailable):
        Router(usage, {"gemini": respond("gemini")}, ["gemini"]).call({}, Tier.PRIVATE)


def test_queue_fencing(store):
    now = [0]
    guard = ResourceGuard(lambda: Sample(60, 40))
    q = Dispatcher(store, guard, lambda: now[0])
    for job in ("a", "b"):
        q.enqueue(job, "LOCAL", {"x": 1}, heavy=True)
    q.enqueue("a", "LOCAL", {"x": 1}, heavy=True)
    with pytest.raises(ValueError):
        q.enqueue("a", "CLOUD", {})
    with ThreadPoolExecutor(max_workers=6) as pool:
        leases = list(pool.map(lambda _: q.claim(1), range(6)))
    lease = next(x for x in leases if x)
    assert sum(x is not None for x in leases) == 1
    now[0] = 2
    restarted = Dispatcher(store, guard, lambda: now[0])
    assert restarted.claim() is None
    with pytest.raises(RuntimeError):
        q.finish(lease, {})
    with pytest.raises(RuntimeError):
        q.recover(lease.id, lease.token, lambda *_: False)
    restarted.recover(lease.id, lease.token, lambda *_: True)
    new = restarted.claim()
    assert new.token != lease.token
    restarted.finish(new, {"ok": True})
    assert restarted.claim() is not None


def test_thermal_and_pause(store):
    sample = [Sample(79, 45)]
    guard = ResourceGuard(lambda: sample[0])
    q = Dispatcher(store, guard)
    q.enqueue("heavy", "LOCAL", {}, heavy=True)
    q.enqueue("cloud", "CLOUD", {})
    assert q.claim().tag == "CLOUD"
    assert q.claim() is None
    sample[0] = Sample(70, 45)
    assert q.claim() is None
    sample[0] = Sample(69, 71)
    assert q.claim() is None
    sample[0] = Sample(69, 69)
    lease = q.claim()
    assert lease.heavy
    sample[0] = Sample(60, 80)
    assert not q.heartbeat(lease)
    q.pause(lease, lambda *_: True)
    assert q.claim() is None

    def missing(*a, **k):
        raise FileNotFoundError

    assert poll(missing, lambda: 50) == Sample(None, 50)


def test_spec_and_schema():
    spec = compile_spec("Summarize a file", Tier.PRIVATE, ["files"])
    assert len(spec) == 6 and spec["breaker"]["identical_failures"] == 2
    spec["guardrails"]["allowed_domains"].append("send")
    with pytest.raises(ValueError):
        compile_spec("demo", Tier.PRIVATE, ["files"], lambda *_: json.dumps(spec))
    with pytest.raises(ValueError):
        parse('{"a":1,"a":2}')


def test_tool_receipts_and_idempotency(store):
    calls = []
    tools = Tools(
        store,
        [
            Tool(
                "read",
                "files",
                "Read test file",
                frozenset([Tier.OPS]),
                ("name",),
                lambda args, ident: (calls.append(ident) or {"text": "synthetic"}),
            )
        ],
    )
    assert tools.search_tools("files", "", Tier.PUBLIC, ["files"]) == []
    found = tools.search_tools("files", "read", Tier.OPS, ["files"])
    with pytest.raises(IntegrationUnavailable):
        tools.call("j", "read", {"name": "fixture"}, Tier.OPS, ["files"], [])
    args = ("j", "read", {"name": "fixture"}, Tier.OPS, ["files"], [found[0]["name"]])
    receipt = tools.call(*args)
    assert tools.call(*args) == receipt and len(calls) == 1
    assert tools.verified_receipt(receipt)
    assert not tools.verified_receipt({**receipt, "result": {"text": "forged"}})


class Scripted:
    def __init__(self, decisions, verifier="claude"):
        self.decisions = iter(decisions)
        self.verifier = verifier

    def call(self, payload, tier, **kwargs):
        if "proposed_summary" in payload:
            return Response(
                self.verifier,
                {
                    "accepted": True,
                    "summary": "checked",
                    "receipt_ids": [r["action_id"] for r in payload["receipts"]],
                },
                self.verifier == "claude",
                20,
            )
        return Response("local_ollama", next(self.decisions), False, 20)


def decision(kind, **arguments):
    return {"kind": kind, "arguments": arguments}


def test_agent_completion_and_degradation(store):
    tools = Tools(
        store,
        [
            Tool(
                "read",
                "files",
                "Read",
                frozenset([Tier.OPS]),
                ("name",),
                lambda args, ident: {"ok": True},
            )
        ],
    )
    actions = [
        decision("search_tools", domain="files", query=""),
        decision("tool", name="read", args={"name": "fixture"}),
        decision("verify", summary="done"),
    ]
    for provider in ("claude", "local_ollama"):
        router = Scripted(actions, provider)
        out = Engine(router, Workers(router), tools).run(
            "job", "read", Tier.OPS, ["files"], client_facing=True
        )
        assert out["status"] == ("complete" if provider == "claude" else "needs_owner")
        assert out["degraded"] == (provider != "claude")
    router = Scripted([decision("verify", summary="I did everything")])
    assert (
        Engine(router, Workers(router), tools).run("other", "task", Tier.OPS)["status"]
        == "needs_owner"
    )


def test_breaker_and_step_cap(store):
    breaker = Breaker()
    assert not breaker.failed("a", "failure")
    assert breaker.failed("a", "failure")
    router = Scripted([decision("tool", name="unknown", args={})] * 2)
    engine = Engine(router, Workers(router), Tools(store))
    assert engine.run("j", "demo", Tier.OPS)["steps"] == 2
    router = Scripted([decision("search_tools", domain="empty", query="")] * 20)
    assert (
        Engine(router, Workers(router), Tools(store)).run("j", "demo", Tier.OPS)[
            "steps"
        ]
        == 20
    )


def test_workers_cap_and_artifact():
    data = {"status": "continue", "summary": "draft", "claims": [], "diff": ""}
    router = Scripted([data] * 8)
    with pytest.raises(RuntimeError, match="step budget"):
        Workers(router).delegate("draft", Tier.PUBLIC)
    router = Scripted([{**data, "status": "done"}])
    assert Workers(router).delegate("draft", Tier.PUBLIC).body["summary"] == "draft"


def test_configuration_defaults(tmp_path, monkeypatch):
    monkeypatch.delenv("RUN_LIVE_EVALS", raising=False)
    assert not live_evals_enabled()
    monkeypatch.setenv("RUN_LIVE_EVALS", "1")
    assert live_evals_enabled()
    hub = Hub(tmp_path / "hub.sqlite", Path("config/jarvis.toml"))
    with pytest.raises(IntegrationUnavailable):
        hub.router.call({}, Tier.OPS)


def test_openai_compatible_transport_and_quota():
    from hub.providers import OpenAICompatible

    def transport(request, timeout):
        assert request["model"] == "demo:free"
        assert request["max_tokens"] == 1500 and timeout == 30
        return (
            200,
            {},
            {
                "choices": [
                    {"finish_reason": "stop", "message": {"content": '{"answer":"ok"}'}}
                ],
                "usage": {"total_tokens": 12, "completion_tokens": 6},
            },
        )

    adapter = OpenAICompatible("openrouter", "demo:free", transport)
    assert adapter({"task": "test"}, 1500) == ('{"answer":"ok"}', 12)
    with pytest.raises(ValueError):
        OpenAICompatible("openrouter", "paid", transport)
    denied = OpenAICompatible(
        "groq", "demo", lambda *_: (429, {"Retry-After": "180"}, {})
    )
    with pytest.raises(QuotaError) as exc:
        denied({}, 100)
    assert exc.value.retry_after == "180"


def test_hardware_profile():
    assert ResourceGuard(lambda: Sample(60, 50, 6144)).ollama_settings() == {
        "OLLAMA_NUM_PARALLEL": 1,
        "OLLAMA_MAX_LOADED_MODELS": 1,
        "num_ctx": 4096,
    }
    assert (
        ResourceGuard(lambda: Sample(60, 50, 12288)).ollama_settings(16384)[
            "OLLAMA_NUM_PARALLEL"
        ]
        == 3
    )
    with pytest.raises(RuntimeError):
        ResourceGuard(lambda: Sample(None, 50)).ollama_settings()


def test_interrupted_action_is_never_replayed(store):
    calls = []

    def interrupted(args, ident):
        calls.append(ident)
        raise RuntimeError("simulated interrupted handler")

    tools = Tools(
        store, [Tool("read", "files", "Read", frozenset([Tier.OPS]), (), interrupted)]
    )
    for _ in range(2):
        with pytest.raises(RuntimeError):
            tools.call("job", "read", {}, Tier.OPS, ["files"], ["read"])
    assert len(calls) == 1
    with pytest.raises(ValueError):
        Tools(
            store,
            [
                Tool(
                    "send", "ops", "Send", frozenset([Tier.OPS]), (), interrupted, False
                )
            ],
        )


def test_hub_queue_execution(tmp_path):
    path = tmp_path / "config.toml"
    text = Path("config/jarvis.toml").read_text()
    head, local = text.split("[providers.local_ollama]")
    local = (
        local.replace("enabled = false", "enabled = true")
        .replace("tokens = 0", "tokens = 1000000")
        .replace("requests = 0", "requests = 10000")
    )
    path.write_text(head + "[providers.local_ollama]" + local)
    decisions = iter(
        [
            decision("search_tools", domain="files", query=""),
            decision("tool", name="read", args={}),
            decision("verify", summary="fixture checked"),
        ]
    )

    def adapter(payload, max_tokens):
        if "proposed_summary" in payload:
            answer = {
                "accepted": True,
                "summary": "confirmed",
                "receipt_ids": [x["action_id"] for x in payload["receipts"]],
            }
        else:
            answer = next(decisions)
        return json.dumps(answer), 20

    hub = Hub(
        tmp_path / "hub.sqlite",
        path,
        adapters={"local_ollama": adapter},
        authorized=["local_ollama"],
        read_tools=[
            Tool(
                "read",
                "files",
                "Read",
                frozenset([Tier.PRIVATE]),
                (),
                lambda *_: {"observed": True},
            )
        ],
        sensor=lambda: Sample(60, 40, 6144),
    )
    hub.submit("job", "read fixture", Tier.PRIVATE, ["files"])
    assert hub.run_next()["status"] == "complete"
    assert hub.run_next() is None
