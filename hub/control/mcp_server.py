"""Explicit stdio-only MCP facade for a host-bound browser session."""

from hub.contracts import Tier
from hub.errors import IntegrationUnavailable
from hub.orchestrator.schemas import encode, object_fields, parse
from hub.security.approvals import ApprovalDenied
from hub.security.secrets import SecretUnavailable
from .gate import ControlDenied


def has_actor(value):
    if type(value) is dict:
        return "actor" in value or any(has_actor(item) for item in value.values())
    if type(value) is list:
        return any(has_actor(item) for item in value)
    return False


class MCPServer:
    def __init__(self, actor, browser):
        if actor != "jarvis" or Tier.OPS not in browser.gate.gateway.principals.get(
            actor, ()
        ):
            raise ControlDenied("control actor denied")
        self.browser = browser
        self.initialized = False
        self.methods = {
            "browser.snapshot": (browser.snapshot, {}),
            "browser.click": (
                browser.click,
                {"ref": {"type": "string", "pattern": "^e[0-9]{1,4}$"}},
            ),
            "browser.fill": (
                browser.fill,
                {
                    "ref": {"type": "string", "pattern": "^e[0-9]{1,4}$"},
                    "text": {"type": "string", "minLength": 1, "maxLength": 200},
                },
            ),
        }

    def list_tools(self):
        return [
            {
                "name": name,
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": list(fields),
                    "properties": fields,
                },
            }
            for name, (_, fields) in self.methods.items()
        ]

    def call(self, name, arguments):
        if name not in self.methods:
            raise ControlDenied("control tool denied")
        method, fields = self.methods[name]
        object_fields(arguments, fields)
        return method(**arguments)

    def handle(self, request):
        ident = request.get("id") if type(request) is dict else None
        response = {"jsonrpc": "2.0", "id": ident}
        try:
            if (
                type(request) is not dict
                or request.get("jsonrpc") != "2.0"
                or set(request) - {"jsonrpc", "id", "method", "params"}
            ):
                raise ValueError
            method = request.get("method")
            params = request.get("params", {})
            if type(params) is not dict or has_actor(params):
                raise ValueError
            if method == "initialize" and not self.initialized:
                if set(params) - {"protocolVersion", "capabilities", "clientInfo"}:
                    raise ValueError
                self.initialized = True
                result = {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "jarvis-control", "version": "3A"},
                }
            elif self.initialized and method == "notifications/initialized":
                object_fields(params, ())
                return None
            elif self.initialized and method == "tools/list":
                object_fields(params, ())
                result = {"tools": self.list_tools()}
            elif self.initialized and method == "tools/call":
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
                raise ValueError
            return {**response, "result": result}
        except (ValueError, TypeError, KeyError):
            return {
                **response,
                "error": {"code": -32602, "message": "invalid_arguments"},
            }
        except (IntegrationUnavailable, ApprovalDenied, SecretUnavailable):
            return {**response, "error": {"code": -32000, "message": "denied"}}

    def serve(self, source, output):
        for line in iter(lambda: source.readline(16001), ""):
            if not line.endswith("\n") or len(line.encode("utf8")) > 16000:
                break
            try:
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
