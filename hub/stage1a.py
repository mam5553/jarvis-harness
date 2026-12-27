"""Compose the Stage 1A components without enabling live integrations."""

from pathlib import Path
import tomllib
import os
from .storage import Store
from .usage import Limit, Usage
from .providers import Router, CHAIN
from .workers import Workers
from .dispatcher import Dispatcher
from .orchestrator import Engine
from .orchestrator.tools import Tools
from .security.gateway import Gateway
from .resources import ResourceGuard
from .contracts import Tier
from .orchestrator.spec_compiler import compile_spec
from .orchestrator.schemas import object_fields, integer, boolean


def load_settings(path: Path):
    data = tomllib.loads(path.read_text(encoding="utf8"))
    object_fields(data, ("stage", "providers", "resources"))
    if data["stage"] != "1A":
        raise ValueError("stage mismatch")
    object_fields(data["providers"], CHAIN)
    limits = {}
    enabled = set()
    for name, entry in data["providers"].items():
        object_fields(
            entry,
            (
                "enabled",
                "percent",
                "daily_tokens",
                "weekly_tokens",
                "daily_requests",
                "weekly_requests",
            ),
        )
        if boolean(entry["enabled"]):
            enabled.add(name)
        limits[name] = Limit(**{k: v for k, v in entry.items() if k != "enabled"})
    resource = object_fields(
        data["resources"],
        (
            "thermal_pause_c",
            "thermal_resume_c",
            "ram_warn_percent",
            "ram_stop_percent",
            "num_ctx",
            "OLLAMA_NUM_PARALLEL",
            "OLLAMA_MAX_LOADED_MODELS",
        ),
    )
    integer(resource["thermal_pause_c"], 78, 80)
    integer(resource["num_ctx"], 8192, 16384)
    for key, value in {
        "thermal_resume_c": 70,
        "ram_warn_percent": 70,
        "ram_stop_percent": 80,
        "OLLAMA_NUM_PARALLEL": 3,
        "OLLAMA_MAX_LOADED_MODELS": 1,
    }.items():
        if type(resource[key]) is not int or resource[key] != value:
            raise ValueError("unsafe resource settings")
    return limits, enabled, resource


def live_evals_enabled():
    return os.environ.get("RUN_LIVE_EVALS") == "1"


class Hub:
    def __init__(
        self,
        db_path,
        settings_path,
        *,
        adapters=None,
        authorized=(),
        read_tools=(),
        action_tools=(),
        mutation_tools=(),
        gateway_options=None,
        actor="jarvis",
        sensor=None,
        governor=None,
    ):
        limits, enabled, resources = load_settings(settings_path)
        self.store = Store(db_path)
        self.usage = Usage(self.store, limits)
        self.router = Router(
            self.usage, adapters or {}, enabled.intersection(authorized)
        )
        self.gateway = Gateway(self.store, **(gateway_options or {}))
        self.tools = Tools(
            self.store,
            read_tools,
            gateway=self.gateway,
            actor=actor,
            action_tools=action_tools,
            mutation_tools=mutation_tools,
        )
        self.workers = Workers(self.router, screen=self.gateway.screen)
        self.engine = Engine(self.router, self.workers, self.tools)
        guard = (
            ResourceGuard(threshold=resources["thermal_pause_c"])
            if sensor is None
            else ResourceGuard(sensor, resources["thermal_pause_c"])
        )
        self.dispatcher = Dispatcher(
            self.store, guard, governor=governor, gateway=self.gateway
        )
        self.resources = guard
        self.resource_config = resources

    def ollama_settings(self):
        return self.resources.ollama_settings(self.resource_config["num_ctx"])

    def submit(self, job_id, request, tier: Tier, domains=(), *, client_facing=False):
        self.gateway.ensure_secret_free(request)
        compile_spec(request, tier, domains)
        boolean(client_facing)
        # A route may fall back to Ollama, so conservatively use the shared
        # heavy local lease until a cloud-only route can be proven.
        return self.dispatcher.enqueue(
            job_id,
            "LOCAL",
            {
                "request": request,
                "tier": tier.value,
                "domains": list(domains),
                "client_facing": client_facing,
            },
            heavy=True,
        )

    def run_next(self):
        lease = self.dispatcher.claim(120)
        if lease is None:
            return None
        job = object_fields(
            lease.payload, ("request", "tier", "domains", "client_facing")
        )
        result = self.engine.run(
            lease.id,
            job["request"],
            Tier(job["tier"]),
            job["domains"],
            client_facing=boolean(job["client_facing"]),
            checkpoint=lambda: self.dispatcher.heartbeat(lease, 120),
        )
        if result["status"] == "paused":
            # Synchronous engine has returned, so its work is stopped here.
            self.dispatcher.pause(lease, lambda *_: True)
        else:
            self.dispatcher.finish(lease, result)
        return result
