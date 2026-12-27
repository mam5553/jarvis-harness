"""Opensky: a cloud vision model proposes ONE desktop action, gated by owner approval.

Jarvis-native equivalent of the outside Opensky Electron app's capability (screenshot a
window, ask a cloud model, take one action). No outside Opensky code is used here; this
module only talks to the CLIs already signed in on the local machine, through hub.command_center.
Off by default, in-memory only, so a runtime restart always comes back off.
"""

from dataclasses import dataclass, asdict
from uuid import uuid4
from ..orchestrator.schemas import digest
import json
import re
import threading

from .gate import ControlDenied
from .desktop import DesktopActions
from .. import injection_defense
from ..security.firewall import Source


class OpenskyDenied(ControlDenied):
    pass


# Fixed, server-validated allowlist. Local Ollama must never appear here. IDs are the
# public model IDs by default; an optional local catalog file (path in the
# JARVIS_OPENSKY_MODEL_CATALOG environment variable) may override the variants
# (agy/grok/codex --help or model-list output), not guesses. Cloud vision is
# disabled for every provider until a pixel classification and redaction gate exists.
# Providers receive only the text description built by prepare_send.
PROVIDERS = {
    "gemini": {
        "label": "Gemini",
        "vision": False,
        "variants": {
            "gemini-flash": "Gemini Flash",
            "gemini-flash-lite": "Gemini Flash Lite",
            "gemini-pro": "Gemini Pro",
        },
    },
    "grok": {
        "label": "Grok",
        "vision": False,
        "variants": {
            "grok-latest": "Grok (CLI default)",
            "grok-4.6": "Grok 4.6",
            "grok-4.5": "Grok 4.5",
        },
    },
    "openai": {
        "label": "OpenAI",
        "vision": False,
        "variants": {
            "gpt-default": "GPT (CLI default)",
        },
    },
}

CATALOG_ENV_VAR = "JARVIS_OPENSKY_MODEL_CATALOG"
_VARIANT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,79}")


def _load_local_catalog(providers):
    """Optionally replace provider variants from a local JSON catalog.

    The file is opt-in through CATALOG_ENV_VAR and lives outside the repository,
    so machine-specific CLI model names never need to be committed. Any read or
    validation problem keeps the built-in public defaults (fail closed).
    """
    import json as _json
    import os as _os

    path = _os.environ.get(CATALOG_ENV_VAR)
    if not path:
        return providers
    try:
        with open(path, encoding="utf-8") as handle:
            data = _json.load(handle)
        if type(data) is not dict:
            return providers
        merged = {
            key: {**info, "variants": dict(info["variants"])}
            for key, info in providers.items()
        }
        for provider, variants in data.items():
            if provider not in merged or type(variants) is not dict or not variants:
                return providers
            clean = {}
            for variant_id, label in variants.items():
                if (
                    type(variant_id) is not str
                    or not _VARIANT_ID.fullmatch(variant_id)
                    or type(label) is not str
                    or not label.strip()
                    or len(label) > 80
                ):
                    return providers
                clean[variant_id] = label
            merged[provider]["variants"] = clean
        return merged
    except (OSError, ValueError):
        return providers


PROVIDERS = _load_local_catalog(PROVIDERS)


# Server-enforced description of what OpenSky may do without a fresh owner approval
# (read_only) versus what always needs one (approval_required). Display-only today:
# there is no route that lets a dashboard request flip a capability's mode, so this
# can never grant auto-execution; see run_approved_action and the Gemini bridge's
# console_approver for the actual enforcement.
TOOL_ACCESS = (
    {
        "capability": "screen_observation",
        "label": "Screen and window observation",
        "mode": "read_only",
    },
    {
        "capability": "model_proposal",
        "label": "Cloud model reviews the screen and proposes one action",
        "mode": "read_only",
    },
    {
        "capability": "desktop_action",
        "label": "Click, type, scroll, hotkey, or focus a window",
        "mode": "approval_required",
    },
    {
        "capability": "gemini_bridge_send",
        "label": "Paste a staged prompt into the Gemini desktop app",
        "mode": "approval_required",
    },
)


def tool_access_catalog() -> list[dict[str, str]]:
    """Copy of the fixed capability list: read-only versus approval-required."""
    return [dict(item) for item in TOOL_ACCESS]


_BRIDGE_LABELS = {
    "disabled": "Disabled",
    "unavailable": "Unavailable",
    "connected": "Connected",
    "staged": "Staged",
    "approval_required": "Approval-Required",
}


def bridge_payload(enabled: bool, bridge_paths: object) -> dict[str, object]:
    """Honest, read-only bridge state for the dashboard. Never stages, sends,
    archives, approves, or creates the bridge folder; see opensky_gemini_bridge.bridge_status.
    """
    from .opensky_gemini_bridge import bridge_status

    info = bridge_status(bridge_paths)
    if not enabled:
        state = "disabled"
    elif not info["root_present"]:
        state = "unavailable"
    elif info["staged_count"]:
        state = "approval_required"
    elif info["answer_count"]:
        state = "staged"
    else:
        state = "connected"
    return {
        "state": state,
        "label": _BRIDGE_LABELS[state],
        "staged_count": info["staged_count"],
        "answer_count": info["answer_count"],
    }


def provider_catalog():
    """Server-rendered allowlist for the dashboard panel; never free-form."""
    return {
        provider: {
            "label": info["label"],
            "vision": info["vision"],
            "variants": [
                {"id": variant_id, "label": variant_label}
                for variant_id, variant_label in info["variants"].items()
            ],
        }
        for provider, info in PROVIDERS.items()
    }


def valid_selection(provider, variant):
    return (
        type(provider) is str
        and type(variant) is str
        and provider in PROVIDERS
        and variant in PROVIDERS[provider]["variants"]
    )


# Hard blocklist: wallets, banking/payments, password managers, private vault.
# Matched case-insensitively as substrings of window title, process name or window
# class, deliberately erring toward over-blocking rather than missing a match.
BLOCKLIST_TERMS = frozenset(
    {
        # wallets
        "phantom",
        "metamask",
        "exodus",
        "ledger live",
        "electrum",
        # banking / payments
        "paypal",
        "venmo",
        "cash app",
        "coinbase",
        "robinhood",
        "kraken",
        "bank",
        "chase",
        "wells fargo",
        "wellsfargo",
        "fidelity",
        "schwab",
        "vanguard",
        "capital one",
        "capitalone",
        "american express",
        "amex",
        "citi.com",
        "discover.com",
        "sofi",
        "etrade",
        "trust wallet",
        "binance",
        "proton pass",
        # password managers
        "1password",
        "bitwarden",
        "lastpass",
        "keepass",
        "dashlane",
        "password",
        # private vault
        "jarvis private vault",
        "tier 1 vault",
        "private vault",
    }
)


@dataclass(frozen=True)
class WindowInfo:
    title: str | None
    process: str | None
    window_class: str | None = None
    handle: int | None = None
    pid: int | None = None


def is_blocked(window):
    """Fail closed: block if any field matches, or the window can't be identified."""
    if type(window) is not WindowInfo or not window.title or not window.process:
        return True
    # Browser titles are site-controlled. Until a trusted origin adapter exists,
    # deny browser surfaces even when their title looks harmless.
    if window.process.casefold() in {
        "chrome.exe",
        "msedge.exe",
        "firefox.exe",
        "brave.exe",
        "opera.exe",
        "vivaldi.exe",
        "chromium.exe",
        "arc.exe",
        "iexplore.exe",
    } or (window.window_class or "").casefold() in {
        "chrome_widgetwin_1",
        "mozillawindowclass",
        "ieframe",
    }:
        return True
    fields = (window.title, window.process, window.window_class or "")
    return any(term in field.casefold() for field in fields for term in BLOCKLIST_TERMS)


def foreground_window(adapter):
    try:
        window = adapter.foreground_window()
    except Exception:
        return None
    return window if type(window) is WindowInfo else None


def verify_window(adapter, expected=None):
    window = foreground_window(adapter)
    if (
        is_blocked(window)
        or not window.handle
        or not window.pid
        or not window.window_class
        or (expected is not None and window != expected)
    ):
        raise OpenskyDenied("blocked or changed window")
    try:
        visible = adapter.visible_windows()
        if window not in visible or any(
            is_blocked(item) or not item.handle or not item.pid or not item.window_class
            for item in visible
        ):
            raise OpenskyDenied("blocked or unidentified visible window")
    except Exception as exc:
        raise OpenskyDenied("unsafe window inventory") from exc
    return window


def capture_screen(adapter, gateway):
    window = verify_window(adapter)
    gateway.checkpoint()
    text = gateway.screen(Source.SCREEN, adapter.screenshot())
    verify_window(adapter, window)
    return window, text


def prepare_send(adapter, window, screen_text, gateway):
    verify_window(adapter, window)
    gateway.checkpoint()
    context = f"Title: {window.title}\nProcess: {window.process}\n{screen_text}"
    return gateway.screen(Source.SCREEN, context)


def capture_image(adapter, window):
    verify_window(adapter, window)
    try:
        image = adapter.screenshot_png_bytes(window)
    except AttributeError:
        return None
    except Exception as exc:
        raise OpenskyDenied("isolated window capture failed") from exc
    verify_window(adapter, window)
    return image


# One action at a time, matching hub.control.desktop.DesktopActions' accepted commands.
ACTION_SCHEMAS = {
    "focus_window": {"title"},
    "hotkey": {"chord"},
    "click": {"x", "y"},
    "type": {"text"},
    "scroll": {"amount"},
}
HOTKEY_CHORDS = ("copy", "save", "alt_tab")


def valid_action_params(command, params):
    if (
        command not in ACTION_SCHEMAS
        or type(params) is not dict
        or set(params) != ACTION_SCHEMAS[command]
    ):
        return False
    if command == "focus_window":
        return type(params["title"]) is str and 1 <= len(params["title"]) <= 80
    if command == "hotkey":
        return params["chord"] in HOTKEY_CHORDS
    if command == "click":
        return (
            type(params["x"]) is int
            and type(params["y"]) is int
            and 0 <= params["x"] <= 10000
            and 0 <= params["y"] <= 10000
        )
    if command == "type":
        return type(params["text"]) is str and 1 <= len(params["text"]) <= 200
    return type(params["amount"]) is int and -50 <= params["amount"] <= 50


ACTION_LINE = re.compile(
    r"ACTION\s+(none|focus_window|hotkey|click|type|scroll)\s+(\{.*\})", re.S
)


def parse_proposed_action(reply):
    """Exactly one action, or None. Never trusts free-form text beyond this one line."""
    if type(reply) is not str:
        return None
    match = ACTION_LINE.search(reply)
    if not match or match[1] == "none":
        return None
    try:
        params = json.loads(match[2])
    except (ValueError, TypeError):
        return None
    if not valid_action_params(match[1], params):
        return None
    return match[1], params


def run_approved_action(gate, action, payload, approval_id, authority, adapter):
    """Checkpoint 3: re-check the blocklist and the target window just before running.

    The desktop session is opened (which re-checks DesktopGate is on, matching the
    current generation) BEFORE the one-time approval grant is consumed, so a desktop
    control outage at approval time (off, killed, or re-generationed) leaves the grant
    unspent and retryable instead of burning it on a run that never happened. Once the
    session opens, the grant is consumed and the adapter is called exactly once: no
    automatic next step.

    OS focus can still change between the last pre-input check and the actual SendInput
    call (no Windows API makes that atomic), so after the action runs this re-reads the
    foreground window one more time and reports honestly ("foreground_stable") rather
    than silently claiming full certainty; it cannot undo input already sent.
    """
    if action.tool != "opensky_action" or action.payload_hash != digest(payload):
        raise OpenskyDenied("approval payload changed")
    if injection_defense.enabled():
        # Recheck at execution that this is still the action the owner asked
        # for, and not one the screen asked for. A payload queued before the
        # defence was enabled has no binding and is denied.
        objective = (
            payload.get("owner_objective") if isinstance(payload, dict) else None
        )
        if (
            not isinstance(objective, str)
            or payload.get("owner_request_digest")
            != injection_defense.owner_binding(objective)
            or not injection_defense.proposal_allowed(
                payload.get("command"),
                payload.get("params"),
                objective,
                payload.get("window_title"),
            )
        ):
            raise OpenskyDenied("approval not bound to the owner's request")
    window = verify_window(adapter)
    if (
        asdict(window) != payload.get("window_identity")
        or window.title != payload["window_title"]
        or window.process != payload["window_process"]
        or not valid_action_params(payload["command"], payload["params"])
    ):
        raise OpenskyDenied("blocked or changed target window")
    session = gate.create_session(authority, "desktop")
    try:
        with gate.lock:
            adapter.validate_target(window, payload["command"], payload["params"])
            with gate.store.transaction() as db:
                gate.gateway.approvals.consume(db, action, approval_id)
            DesktopActions(gate, session, adapter).execute(
                payload["command"], payload["params"], expected_window=window
            )
    finally:
        gate.revoke(authority, session)
    foreground_stable = foreground_window(adapter) == window
    return {
        "executed": True,
        "command": payload["command"],
        "foreground_stable": foreground_stable,
    }


class OpenskyPanel:
    """In-memory only: off by default, and off again after every process restart."""

    def __init__(self, gateway, bridge_paths=None):
        self.gateway = gateway
        self.lock = threading.RLock()
        self._enabled = False
        self._selection = (None, None)
        self.generation = uuid4().hex
        self.busy = False
        if bridge_paths is None:
            from .opensky_gemini_bridge import BridgePaths

            bridge_paths = BridgePaths()
        self.bridge_paths = bridge_paths
        self.cancel_pending()

    def cancel_pending(self):
        # Existing queue rows are cancelled on restart/revocation, including older schemas.
        with self.gateway.store.transaction() as db:
            if db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='approval_queue'"
            ).fetchone():
                db.execute(
                    "DELETE FROM approval_queue WHERE json_extract(action, '$.tool')='opensky_action'"
                )

    def invalidate(self):
        self.generation = uuid4().hex
        self.cancel_pending()

    def check(self, generation):
        with self.lock:
            if not self._enabled or generation != self.generation:
                raise OpenskyDenied("Opensky authorization revoked")
            self.gateway.checkpoint()

    def current(self, payload):
        with self.lock:
            return (
                self._enabled
                and payload.get("generation") == self.generation
                and payload.get("expires", 0) > self.gateway.clock()
            )

    def status(self):
        with self.lock:
            provider, variant = self._selection
            return {
                "enabled": self._enabled,
                "provider": provider,
                "variant": variant,
                "providers": provider_catalog(),
                "bridge": bridge_payload(self._enabled, self.bridge_paths),
                "tool_access": tool_access_catalog(),
            }

    def enabled(self):
        with self.lock:
            return self._enabled

    def selection(self):
        with self.lock:
            return self._selection

    def on(self, authority):
        self.gateway.approvals.require_owner(authority)
        with self.lock:
            self.gateway.checkpoint()
            self._enabled = True
        return self.status()

    def off(self, authority):
        self.gateway.approvals.require_owner(authority)
        with self.lock:
            self._enabled = False
            self.invalidate()
        return self.status()

    def select(self, authority, provider, variant):
        self.gateway.approvals.require_owner(authority)
        if not valid_selection(provider, variant):
            raise ValueError("invalid Opensky provider or variant")
        with self.lock:
            if self._selection != (provider, variant):
                self.invalidate()
            self._selection = (provider, variant)
        return self.status()

    def revoke(self):
        """Forced off by the kill switch; no owner check, matches gate.off semantics."""
        with self.lock:
            self._enabled = False
            self._selection = (None, None)
            self.invalidate()
