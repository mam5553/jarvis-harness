"""Bounded agentic execution over explicit read-only tools and worker adapters."""

from ..contracts import Tier
from ..errors import IntegrationUnavailable
from ..usage import BudgetExhausted
from .schemas import object_fields, string, digest, boolean, compact_size
from .spec_compiler import compile_spec

MAX_STEPS = 20


class Breaker:
    def __init__(self):
        self.failures = {}

    def failed(self, action, signature):
        history = self.failures.setdefault(action, [])
        history.append(signature)
        return history.count(signature) >= 2 or len(history) >= 3


class Engine:
    def __init__(self, router, workers, tools):
        self.router = router
        self.workers = workers
        self.tools = tools

    def run(
        self,
        job_id,
        request,
        tier: Tier,
        domains=(),
        *,
        client_facing=False,
        spec_planner=None,
        checkpoint=lambda: True,
    ):
        from ..security.firewall import Source

        self.tools.gateway.ensure_secret_free(request)
        string(job_id, 128)
        spec = compile_spec(request, tier, domains, spec_planner)
        domains = tuple(spec["guardrails"]["allowed_domains"])
        breaker = Breaker()
        receipts = {}
        artifacts = {}
        discoveries = {}
        last = []
        steps = 0

        def result(status, reason, *, verified=False, provider=None):
            # No unverified output can claim completion.
            degraded = client_facing and not verified
            return {
                "status": status,
                "reason": reason,
                "steps": steps,
                "degraded": degraded,
                "frontier_verified": verified,
                "verifier": provider,
                "receipts": list(receipts.values()),
                "artifacts": list(artifacts.values()),
            }

        for steps in range(1, min(MAX_STEPS, spec["guardrails"]["max_steps"]) + 1):
            if not checkpoint():
                return result("paused", "lease or resource pause")
            action = "plan"
            try:
                # Preserve constraints, provenance and all evidence identifiers,
                # while limiting prior conversational observations to two.
                context = {
                    "spec": spec,
                    "step": steps,
                    "recent": last[-2:],
                    "receipts": [
                        {"id": k, "tool": r["tool"], "hash": r["result_hash"]}
                        for k, r in receipts.items()
                    ],
                    "artifacts": [
                        {"id": k, "provider": a["provider"]}
                        for k, a in artifacts.items()
                    ],
                    "argument_schemas": {
                        "search_tools": {"domain": "string", "query": "string"},
                        "tool": {
                            "name": "discovered tool name",
                            "args": "object matching tool arguments",
                        },
                        "delegate": {"task": "string"},
                        "verify": {"summary": "string"},
                    },
                    "decision_schema": {
                        "kind": "search_tools | tool | delegate | verify",
                        "arguments": "object",
                    },
                }
                decision = object_fields(
                    self.tools.gateway.screen(
                        Source.AGENT, self.router.call(context, tier, worker=True).value
                    ),
                    ("kind", "arguments"),
                )
                kind = decision["kind"]
                args = decision["arguments"]
                action = digest(decision)
                if kind == "search_tools":
                    object_fields(args, ("domain", "query"))
                    found = self.tools.search_tools(
                        args["domain"], args["query"], tier, domains
                    )
                    discoveries.update({t["name"]: t for t in found})
                    observation = {"tools": found}
                elif kind == "tool":
                    object_fields(args, ("name", "args"))
                    receipt = self.tools.call(
                        job_id, args["name"], args["args"], tier, domains, discoveries
                    )
                    receipts[receipt["action_id"]] = receipt
                    observation = {"receipt": receipt}
                elif kind == "delegate":
                    object_fields(args, ("task",))
                    artifact = self.workers.delegate(args["task"], tier, checkpoint)
                    key = digest({"provider": artifact.provider, "body": artifact.body})
                    artifacts[key] = {
                        "provider": artifact.provider,
                        "body": artifact.body,
                        "id": key,
                    }
                    observation = {"artifact": artifacts[key]}
                elif kind == "verify":
                    object_fields(args, ("summary",))
                    string(args["summary"], 1500)
                    if not receipts or not all(
                        self.tools.verified_receipt(r) for r in receipts.values()
                    ):
                        return result(
                            "needs_owner", "completion requires trusted tool evidence"
                        )
                    verification_input = {
                        "spec": spec,
                        "proposed_summary": args["summary"],
                        "receipts": list(receipts.values()),
                        "artifacts": list(artifacts.values()),
                        "schema": {
                            "accepted": "boolean",
                            "summary": "string",
                            "receipt_ids": ["exact ids"],
                        },
                    }
                    try:
                        reply = self.router.call(
                            verification_input,
                            tier,
                            exclude={a["provider"] for a in artifacts.values()}
                            if tier is not Tier.PRIVATE
                            else (),
                        )
                    except IntegrationUnavailable:
                        return result("needs_owner", "independent verifier unavailable")
                    verdict = object_fields(
                        self.tools.gateway.screen(Source.AGENT, reply.value),
                        ("accepted", "summary", "receipt_ids"),
                    )
                    boolean(verdict["accepted"])
                    string(verdict["summary"], 1500)
                    ids = verdict["receipt_ids"]
                    if (
                        type(ids) is not list
                        or any(type(x) is not str for x in ids)
                        or sorted(ids) != sorted(receipts)
                    ):
                        raise ValueError("verifier receipt references invalid")
                    if not verdict["accepted"]:
                        return result(
                            "needs_owner",
                            "verifier rejected work",
                            provider=reply.provider,
                        )
                    if client_facing and not reply.frontier:
                        return result(
                            "needs_owner",
                            "frontier verification unavailable",
                            provider=reply.provider,
                        )
                    return result(
                        "complete",
                        verdict["summary"],
                        verified=reply.frontier,
                        provider=reply.provider,
                    )
                else:
                    raise ValueError("unknown decision")
                if compact_size(observation) > 3500:
                    raise ValueError("observation exceeds bound")
                last = (last + [observation])[-2:]
            except InterruptedError:
                return result("paused", "lease or resource pause")
            except (
                ValueError,
                RuntimeError,
                TypeError,
                OSError,
                KeyError,
                IntegrationUnavailable,
                BudgetExhausted,
            ) as exc:
                # No exception payload can leak into a subsequent prompt.
                signature = type(exc).__name__
                if breaker.failed(action, signature):
                    return result("needs_owner", "circuit breaker: " + signature)
                last = (last + [{"failure": signature}])[-2:]
        return result("needs_owner", "orchestrator step cap reached")
