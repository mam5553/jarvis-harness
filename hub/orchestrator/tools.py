"""Domain-indexed tool definitions, with all execution behind the gateway."""

from dataclasses import dataclass
import re
from types import MappingProxyType

from ..contracts import Tier
from ..security.firewall import Source
from ..security.gateway import Gateway, SENSITIVE
from .schemas import parse, string


@dataclass(frozen=True)
class Tool:
    name: str
    domain: str
    description: str
    tiers: frozenset
    arguments: tuple
    handler: object
    read_only: bool = True
    kind: str = "read"
    data_tier: Tier | None = None
    destination: str = "local"
    destination_argument: str | None = None
    egress: str | None = None
    secret_names: tuple = ()
    argument_types: tuple = ()
    source: Source = Source.TOOL
    actors: frozenset | None = None

    @property
    def contextual(self):
        return (
            not self.read_only
            or self.destination != "local"
            or self.destination_argument is not None
            or self.egress is not None
            or bool(self.secret_names)
            or self.source is not Source.TOOL
        )


class Tools:
    def __init__(
        self,
        store,
        tools=(),
        *,
        gateway=None,
        actor="jarvis",
        action_tools=(),
        mutation_tools=(),
    ):
        self.store = store
        self.gateway = gateway if gateway is not None else Gateway(store)
        if self.gateway.store.path != store.path or type(actor) is not str:
            raise ValueError("gateway store or actor mismatch")
        self.actor = actor
        tools = tuple(tools)
        actions = tuple(action_tools)
        if any(t.read_only is not True or t.kind != "read" for t in tools):
            raise ValueError("read tool registration requires read-only handlers")
        if any(
            t.read_only is not False
            or t.kind not in SENSITIVE
            or t.destination == "local"
            for t in actions
        ):
            raise ValueError(
                "action tool registration requires an explicit sensitive kind"
            )
        mutations = tuple(mutation_tools)
        if any(
            t.read_only is not False
            or t.kind != "mutate"
            or t.destination != "local"
            or t.destination_argument is not None
            or t.egress is not None
            or t.secret_names != ()
            or t.data_tier is None
            for t in mutations
        ):
            raise ValueError("mutation tools must be local and scoped")
        registry = {}
        for tool in tools + actions + mutations:
            self._validate(tool)
            if tool.name in registry:
                raise ValueError("duplicate tool")
            registry[tool.name] = tool
        self.tools = MappingProxyType(registry)
        self.gateway.bind(registry)

    @staticmethod
    def _validate(tool):
        if (
            type(tool) is not Tool
            or not callable(tool.handler)
            or type(tool.name) is not str
            or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,79}", tool.name)
            or type(tool.tiers) is not frozenset
            or not tool.tiers
            or any(type(tier) is not Tier for tier in tool.tiers)
            or (tool.data_tier is not None and type(tool.data_tier) is not Tier)
            or (tool.contextual and tool.data_tier is None)
            or type(tool.source) is not Source
        ):
            raise ValueError("invalid tool policy")
        if tool.actors is not None and (
            type(tool.actors) is not frozenset
            or not tool.actors
            or any(type(actor) is not str or not actor for actor in tool.actors)
        ):
            raise ValueError("invalid actor scope")
        if (
            tool.kind == "zero_retention"
            and (
                Tier.PRIVATE in tool.tiers
                or tool.data_tier is Tier.PRIVATE
                or tool.name == "memory.tier1.zero_retention"
            )
            and (
                tool.actors != frozenset({"jarvis"})
                or tool.tiers != frozenset({Tier.PRIVATE})
                or tool.data_tier is not Tier.PRIVATE
                or tool.destination != "offline-zero-retention"
                or tool.destination_argument != "destination"
                or tool.egress is not None
                or tool.secret_names
            )
        ):
            raise ValueError("offline zero-retention stub required")
        string(tool.domain, 80)
        string(tool.description, 500)
        string(tool.destination, 400)
        if (
            type(tool.arguments) is not tuple
            or any(type(key) is not str or not key for key in tool.arguments)
            or len(set(tool.arguments)) != len(tool.arguments)
            or type(tool.argument_types) is not tuple
            or (
                tool.argument_types
                and (
                    len(tool.argument_types) != len(tool.arguments)
                    or any(
                        value not in (str, int, bool) for value in tool.argument_types
                    )
                )
            )
            or type(tool.secret_names) is not tuple
            or any(type(name) is not str or not name for name in tool.secret_names)
            or (
                tool.destination_argument is not None
                and tool.destination_argument not in tool.arguments
            )
            or (tool.egress is not None and type(tool.egress) is not str)
        ):
            raise ValueError("invalid argument or destination policy")

    def search_tools(self, domain, query, tier, allowed_domains, limit=5):
        self.gateway.checkpoint()
        string(domain, 80)
        if (
            type(query) is not str
            or len(query) > 100
            or type(limit) is not int
            or not 1 <= limit <= 5
        ):
            raise ValueError("search bounds")
        found = [
            {
                "name": t.name,
                "description": t.description,
                "arguments": list(t.arguments),
            }
            for t in self.tools.values()
            if t.domain == domain
            and self.gateway.visible(t, self.actor, tier, allowed_domains)
            and query.casefold() in (t.name + " " + t.description).casefold()
        ][:limit]
        self.gateway.ensure_secret_free(found)
        return found

    def prepare_action(self, job_id, name, args, tier, domains, discovered):
        return self.gateway.prepare_action(
            job_id, name, args, self.actor, tier, domains, discovered
        )

    def call(self, job_id, name, args, tier, domains, discovered, *, approval_id=None):
        return self.gateway.invoke(
            job_id, name, args, self.actor, tier, domains, discovered, approval_id
        )

    def verified_receipt(self, receipt):
        with self.store.transaction() as db:
            row = db.execute(
                "SELECT receipt FROM actions WHERE id=? AND state='done'",
                (receipt["action_id"],),
            ).fetchone()
            return bool(row and parse(row[0]) == receipt)
