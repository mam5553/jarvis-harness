"""Newline-delimited JSON-RPC memory facade with host-bound identity."""

from uuid import uuid4
import re
from hub.contracts import Tier
from hub.errors import IntegrationUnavailable
from hub.orchestrator.schemas import (
    encode,
    parse,
    object_fields,
    compact_size,
    string,
    integer,
)
from hub.orchestrator.tools import Tool, Tools
from hub.security.gateway import GatewayDenied
from .policy import OPS_ACTORS, ACTORS, PUBLIC
from .ops_store import OPS_COLLECTIONS, PUBLIC_COLLECTIONS

# JSON schemas and gateway registration derive from the same field definitions.
COLLECTION_OPS = {"type": "string", "enum": sorted(OPS_COLLECTIONS)}
COLLECTION_PUBLIC = {"type": "string", "enum": sorted(PUBLIC_COLLECTIONS)}
LIMIT = {"type": "integer", "minimum": 1, "maximum": 5}
BODY = {"type": "string", "minLength": 1, "maxLength": 4000}
KEY = {"type": "string", "pattern": "^[0-9a-f]{64}$"}
IDENT = {"type": "string", "minLength": 36, "maxLength": 36}
SPECS = {
    "memory.ops.search": (
        OPS_ACTORS,
        Tier.OPS,
        "read",
        {
            "collection": COLLECTION_OPS,
            "query": {"type": "string", "minLength": 1, "maxLength": 500},
            "limit": LIMIT,
        },
    ),
    "memory.ops.upsert": (
        OPS_ACTORS,
        Tier.OPS,
        "mutate",
        {"collection": COLLECTION_OPS, "body": BODY, "idempotency_key": KEY},
    ),
    "memory.ops.revoke": (OPS_ACTORS, Tier.OPS, "mutate", {"record_id": IDENT}),
    "memory.public.read": (
        ACTORS,
        Tier.PUBLIC,
        "read",
        {"collection": COLLECTION_PUBLIC, "limit": LIMIT},
    ),
    "memory.public.write": (
        frozenset({"public_worker"}),
        Tier.PUBLIC,
        "mutate",
        {
            "collection": COLLECTION_PUBLIC,
            "body": BODY,
            "idempotency_key": KEY,
            "source_tier": {"type": "string", "const": PUBLIC},
        },
    ),
    "memory.public.publish": (
        frozenset({"public_worker", "jarvis"}),
        Tier.PUBLIC,
        "mutate",
        {"draft_id": IDENT},
    ),
    "memory.public.revoke": (
        frozenset({"jarvis"}),
        Tier.PUBLIC,
        "mutate",
        {"record_id": IDENT},
    ),
}


class MCPServer:
    def __init__(self, actor, gateway, policy, ops, sandbox):
        if type(actor) is not str:
            raise GatewayDenied("denied")
        if ops.policy is not policy or sandbox.policy is not policy:
            raise ValueError("memory policy mismatch")
        self._actor = actor
        self._gateway = gateway
        self._policy = policy
        self._ops = ops
        self._sandbox = sandbox
        self._tier = Tier.PUBLIC if actor == "public_worker" else Tier.OPS
        self._initialized = False
        self._closed = False

        def publish(args):
            with policy.lock:
                draft = sandbox.for_publication(actor, args["draft_id"])
                return ops.publish(actor, draft)

        handlers = {
            "memory.ops.search": lambda a: ops.search(
                actor, a["collection"], a["query"], a["limit"]
            ),
            "memory.ops.upsert": lambda a: ops.upsert(
                actor, a["collection"], a["body"], a["idempotency_key"]
            ),
            "memory.ops.revoke": lambda a: ops.revoke(actor, a["record_id"]),
            "memory.public.read": lambda a: ops.read_projection(
                actor, a["collection"], a["limit"]
            ),
            "memory.public.write": lambda a: sandbox.write(
                actor,
                a["collection"],
                a["body"],
                a["idempotency_key"],
                a["source_tier"],
            ),
            "memory.public.publish": publish,
            "memory.public.revoke": lambda a: ops.revoke_projection(
                actor, a["record_id"]
            ),
        }

        def bind(handler):
            def call(args, action_id, context=None):
                if context is not None:
                    context.checkpoint()
                return handler(args)

            return call

        reads, mutations = [], []
        for name, (actors, tier, kind, fields) in SPECS.items():
            tool = Tool(
                name,
                "memory",
                name,
                frozenset({Tier.OPS, Tier.PUBLIC})
                if tier is Tier.PUBLIC
                else frozenset({Tier.OPS}),
                tuple(fields),
                bind(handlers[name]),
                read_only=kind == "read",
                kind=kind,
                data_tier=tier,
                actors=actors,
                argument_types=tuple(
                    int if field["type"] == "integer" else str
                    for field in fields.values()
                ),
            )
            (reads if kind == "read" else mutations).append(tool)
        self._tools = Tools(
            gateway.store, reads, gateway=gateway, actor=actor, mutation_tools=mutations
        )

    def submit_public(self, collection, body, idempotency_key, source_tier):
        """Trusted local host entry point, absent from JSON-RPC tools."""
        from .tier3_sandbox import public_body

        with self._policy.lock:
            self._gateway.checkpoint()
            self._policy.require(self._actor, PUBLIC, "submit")
            public_body(body, source_tier)
            self._ops.check_public_submission(self._actor, body)
            return self._sandbox.submit(
                self._actor, collection, body, idempotency_key, source_tier
            )

    def _visible(self):
        self._gateway.checkpoint()
        if not self._policy.active(self._actor):
            return {}
        return {
            name: tool
            for name, tool in self._tools.tools.items()
            if self._gateway.visible(tool, self._actor, self._tier, {"memory"})
        }

    def list_tools(self):
        with self._policy.lock:
            return [
                {
                    "name": name,
                    "description": tool.description,
                    "inputSchema": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": list(SPECS[name][3]),
                        "properties": parse(encode(SPECS[name][3])),
                    },
                }
                for name, tool in self._visible().items()
            ]

    def call(self, name, arguments):
        with self._policy.lock:
            if not self._policy.active(self._actor):
                raise GatewayDenied("revoked")
            if type(name) is not str or name not in self._visible():
                raise GatewayDenied("denied")
            fields = SPECS[name][3]
            object_fields(arguments, fields)
            for field, schema in fields.items():
                value = arguments[field]
                if schema["type"] == "integer":
                    integer(value, schema["minimum"], schema["maximum"])
                else:
                    string(value, schema.get("maxLength", 4000))
                    if len(value) < schema.get("minLength", 1):
                        raise ValueError("invalid_arguments")
                    if "enum" in schema and value not in schema["enum"]:
                        raise ValueError("invalid_arguments")
                    if "const" in schema and value != schema["const"]:
                        raise ValueError("invalid_arguments")
                    if "pattern" in schema and not re.fullmatch(
                        schema["pattern"], value
                    ):
                        raise ValueError("invalid_arguments")
            if compact_size(arguments) > 8000:
                raise ValueError("invalid_arguments")
            # Unique gateway job per request ensures every read/revoke rechecks
            # state, while the backend binds mutations to caller idempotency keys.
            return self._tools.call(
                uuid4().hex, name, arguments, self._tier, {"memory"}, {name}
            )["result"]

    def handle(self, request):
        if self._closed:
            return None
        ident = request.get("id") if type(request) is dict else None
        response = {"jsonrpc": "2.0", "id": ident}
        try:
            if type(request) is not dict or request.get("jsonrpc") != "2.0":
                raise ValueError("invalid_arguments")
            method = request.get("method")
            params = request.get("params", {})
            if type(params) is not dict:
                raise ValueError("invalid_arguments")
            if method == "initialize":
                if self._initialized or set(params) & {
                    "actor",
                    "tier",
                    "token",
                    "dsn",
                    "authorization",
                }:
                    self._closed = True
                    raise ValueError("invalid_arguments")
                self._initialized = True
                result = {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "jarvis-memory", "version": "2A"},
                }
            elif not self._initialized:
                raise ValueError("invalid_arguments")
            elif method == "notifications/initialized":
                return None
            elif method == "tools/list":
                object_fields(params, ())
                result = {"tools": self.list_tools()}
            elif method == "tools/call":
                object_fields(params, ("name", "arguments"))
                result = {
                    "content": [
                        {
                            "type": "text",
                            "text": encode(
                                self.call(params["name"], params["arguments"])
                            ),
                        }
                    ]
                }
            else:
                return {
                    **response,
                    "error": {"code": -32601, "message": "invalid_arguments"},
                }
            return {**response, "result": result}
        except (ValueError, TypeError, KeyError):
            return {
                **response,
                "error": {"code": -32602, "message": "invalid_arguments"},
            }
        except GatewayDenied as error:
            message = "revoked" if str(error) == "revoked" else "denied"
            return {**response, "error": {"code": -32000, "message": message}}
        except IntegrationUnavailable:
            return {**response, "error": {"code": -32000, "message": "unavailable"}}

    def serve(self, source, output):
        while not self._closed:
            line = source.readline(16001)
            if not line:
                break
            try:
                if len(line.encode("utf-8")) > 16000 or not line.endswith("\n"):
                    self._closed = True
                    raise ValueError("invalid_arguments")
                response = self.handle(parse(line))
            except ValueError:
                response = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32602, "message": "invalid_arguments"},
                }
            if response is not None:
                output.write(encode(response) + "\n")
                output.flush()
