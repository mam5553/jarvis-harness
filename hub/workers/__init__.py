"""Bounded delegation. Workers return only compact structured artifacts."""

from dataclasses import dataclass
from ..orchestrator.schemas import object_fields, string, strings, compact_size

from ..security.firewall import Firewall, Source

MAX_STEPS = 8
ARTIFACT_TOKENS = 1500


@dataclass(frozen=True)
class Artifact:
    provider: str
    body: dict


class Workers:
    def __init__(self, router, *, screen=None):
        self.router = router
        self.screen = screen if screen is not None else Firewall().screen

    def delegate(self, task, tier, checkpoint=lambda: True):
        string(task)
        notes = []
        for step in range(MAX_STEPS):
            if not checkpoint():
                raise InterruptedError("lease or resource pause")
            response = self.router.call(
                {
                    "task": task,
                    "step": step + 1,
                    "observations": notes,
                    "schema": {
                        "status": "continue or done",
                        "summary": "string",
                        "claims": ["string"],
                        "diff": "string or empty",
                    },
                },
                tier,
                worker=True,
                max_tokens=ARTIFACT_TOKENS,
            )
            data = object_fields(
                self.screen(Source.AGENT, response.value),
                ("status", "summary", "claims", "diff"),
            )
            string(data["summary"], 1500)
            if type(data["claims"]) is not list or (
                data["claims"] and not strings(data["claims"], 8)
            ):
                raise ValueError("invalid artifact claims")
            if type(data["diff"]) is not str or compact_size(data) > ARTIFACT_TOKENS:
                raise ValueError("invalid artifact budget")
            if data["status"] == "done":
                return Artifact(response.provider, data)
            if data["status"] != "continue":
                raise ValueError("invalid worker status")
            notes = [data["summary"]]
        raise RuntimeError("worker step budget exhausted")
