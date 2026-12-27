"""Red-Alert Sandbox Mode controller for isolated self-pentest and hackathon use.

Provides:
- Manual-only armed state persisted atomically in ``red_alert_sandbox.json``
  next to the hub SQLite store (never inside ``command_center.json``).
- Fail-closed startup and corruption handling (missing or invalid state => OFF).
- Strict target isolation checks for URLs, hosts/IPs, and read-only workspace
  filesystem paths, always blocking Tailscale, public targets, obfuscated IPs,
  personal folders, browser/wallet profiles, and secret/env/vault files.
- Append-only JSONL audit logging to ``red_alert_audit.jsonl`` with target
  sanitization and truncation.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import tempfile
import threading
from typing import Any, NoReturn
from urllib.parse import urlsplit

BANNER_TEXT: str = "RED-ALERT SANDBOX MODE ARMED — ISOLATED / LOCALHOST-STAGING ONLY"
SCOPE_LABEL: str = "isolated-localhost-staging-only"
STATE_FILENAME: str = "red_alert_sandbox.json"
AUDIT_FILENAME: str = "red_alert_audit.jsonl"
WORKSPACE_DIRNAME: str = "red_alert_workspace"
MAX_TARGET_LOG_LEN: int = 200

_ALLOWED_STATE_KEYS: frozenset[str] = frozenset(
    {"red_alert_sandbox_mode", "staging_allowlist"}
)
_VALID_AUDIT_EVENTS: frozenset[str] = frozenset(
    {
        "arm",
        "disarm",
        "refused_arm",
        "refused_disarm",
        "target_allowed",
        "target_blocked",
        "state_corrupt",
    }
)

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

_TAILSCALE_NET: IPNetwork = ipaddress.ip_network("100.64.0.0/10")
_TAILSCALE_NET_V6: IPNetwork = ipaddress.ip_network("fd7a:115c:a1e0::/48")
_STAGING_PRIVATE_NETS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/32"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::/128"),
)
_LOCAL_STAGING_TLDS: tuple[str, ...] = (
    ".local",
    ".localhost",
    ".internal",
    ".lan",
    ".home.arpa",
    ".test",
    ".invalid",
    ".localdomain",
    ".staging",
    ".corp",
    ".intranet",
    ".private",
)

_SCHEME_PREFIX_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_NON_HTTP_COLON_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]{1,}:(.*)$")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:[/\\]")
_BRACKETED_IPV6_RE = re.compile(r"^\[([^\]]+)\](?::(\d{1,5}))?$")
_HOST_PORT_RE = re.compile(r"^([^:]+):(\d{1,5})$")
_DNS_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_DECIMAL_INT_RE = re.compile(r"^\d+$")
_HEX_INT_RE = re.compile(r"^0[xX][0-9a-fA-F]+$")
_DOTTED_NUMERIC_RE = re.compile(
    r"^(?:0[xX][0-9a-fA-F]+|\d+)(?:\.(?:0[xX][0-9a-fA-F]+|\d+))*$"
)
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_USERINFO_REDACT_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*://)[^/@]+@")
_QUERY_SECRET_RE = re.compile(
    r"((?:[?&])(?:token|key|api_key|apikey|secret|password|passwd|auth|bearer|access_token)=)[^&]*",
    re.IGNORECASE,
)

_PERSONAL_TOP_DIRS: tuple[str, ...] = (
    "Documents",
    "Desktop",
    "Downloads",
    ".ssh",
    ".aws",
    ".gnupg",
)
_WALLET_DIR_NAMES: tuple[str, ...] = (
    "Exodus",
    "Electrum",
    ".electrum",
    ".bitcoin",
    "Bitcoin",
    ".ethereum",
    "Ethereum",
    ".solana",
    "Solana",
    "Phantom",
    "MetaMask",
    "Ledger Live",
    "Trust Wallet",
)
_WALLET_PARENTS: tuple[tuple[str, ...], ...] = (
    (),
    ("AppData", "Roaming"),
    ("AppData", "Local"),
    (".config",),
    ("Library", "Application Support"),
)
_BROWSER_PROFILE_SUBPATHS: tuple[tuple[str, ...], ...] = (
    ("AppData", "Local", "Google", "Chrome", "User Data"),
    ("AppData", "Roaming", "Google", "Chrome", "User Data"),
    ("AppData", "Local", "Microsoft", "Edge", "User Data"),
    ("AppData", "Roaming", "Microsoft", "Edge", "User Data"),
    ("AppData", "Local", "BraveSoftware"),
    ("AppData", "Roaming", "BraveSoftware"),
    ("AppData", "Local", "Mozilla", "Firefox", "Profiles"),
    ("AppData", "Roaming", "Mozilla", "Firefox", "Profiles"),
    ("Library", "Application Support", "Google", "Chrome"),
    ("Library", "Application Support", "Microsoft Edge"),
    ("Library", "Application Support", "BraveSoftware"),
    ("Library", "Application Support", "Firefox", "Profiles"),
    (".config", "google-chrome"),
    (".config", "chromium"),
    (".config", "BraveSoftware"),
    (".config", "microsoft-edge"),
    (".mozilla",),
)
_SECRET_NAME_PREFIXES: tuple[str, ...] = (
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "credentials",
    "secrets",
    "vault",
)
_SECRET_NAME_SUFFIXES: tuple[str, ...] = (".pem", ".key")


class RedAlertDenied(PermissionError):
    """Raised when an automated caller attempts to arm red-alert sandbox mode."""


@dataclass(frozen=True)
class TargetDecision:
    """Decision returned by :meth:`RedAlertSandboxController.check_target`."""

    allowed: bool
    reason: str
    normalized: str


def _sanitize_target(raw: object) -> str:
    """Redact credentials and truncate a target string for safe audit logging."""
    if not isinstance(raw, str):
        text = repr(raw)
    else:
        text = raw
    text = _CONTROL_CHAR_RE.sub(" ", text)
    text = _USERINFO_REDACT_RE.sub(r"\1[redacted]@", text)
    text = _QUERY_SECRET_RE.sub(r"\1[redacted]", text)
    return text[:MAX_TARGET_LOG_LEN]


def _unwrap_ip(ip_obj: IPAddress) -> IPAddress:
    """Unwrap IPv4-mapped IPv6 addresses to their IPv4 form."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def _is_obfuscated_ip(host: str) -> bool:
    """Return True for decimal, hex, octal, or shortened numeric IPv4 forms."""
    if _DECIMAL_INT_RE.fullmatch(host) or _HEX_INT_RE.fullmatch(host):
        return True
    if _DOTTED_NUMERIC_RE.fullmatch(host):
        parts = host.split(".")
        if len(parts) != 4:
            return True
        for part in parts:
            if part.startswith(("0x", "0X")):
                return True
            if len(part) > 1 and part.startswith("0"):
                return True
    return False


def _is_valid_hostname(host: str) -> bool:
    """Validate RFC-style DNS hostname syntax."""
    if not host or len(host) > 253:
        return False
    labels = host.split(".")
    if any(not _DNS_LABEL_RE.fullmatch(label) for label in labels):
        return False
    return True


def _is_tailscale_host(host: str) -> bool:
    """Return True if hostname belongs to the Tailscale MagicDNS suffix."""
    lower = host.casefold()
    return lower == "ts.net" or lower.endswith(".ts.net")


def _is_public_domain(host: str) -> bool:
    """Return True for multi-label hostnames outside local/staging suffixes."""
    lower = host.casefold()
    if lower == "localhost" or "." not in lower:
        return False
    return not any(lower.endswith(suffix) for suffix in _LOCAL_STAGING_TLDS)


def _is_within(candidate: Path, base: Path) -> bool:
    """Return True if ``candidate`` equals or resides beneath ``base``."""
    cand_norm = os.path.normcase(os.path.normpath(str(candidate)))
    base_norm = os.path.normcase(os.path.normpath(str(base)))
    try:
        return os.path.commonpath([cand_norm, base_norm]) == base_norm
    except ValueError:
        return False


def _parse_allowlist_entry(
    entry: str,
) -> tuple[str, IPAddress | IPNetwork | str] | None:
    """Parse one user-configured staging allowlist entry.

    Returns ``(normalized_string, parsed_matcher)`` or ``None`` if invalid.
    """
    if (
        not isinstance(entry, str)
        or not entry
        or entry != entry.strip()
        or _CONTROL_CHAR_RE.search(entry)
        or any(ch.isspace() for ch in entry)
        or "%" in entry
    ):
        return None
    stripped = entry[:-1] if entry.endswith(".") else entry
    if not stripped:
        return None
    if _is_obfuscated_ip(stripped):
        return None
    if "/" in stripped:
        try:
            net = ipaddress.ip_network(stripped, strict=False)
        except ValueError:
            return None
        return (str(net), net)
    try:
        ip_obj = _unwrap_ip(ipaddress.ip_address(stripped))
        return (str(ip_obj), ip_obj)
    except ValueError:
        pass
    lower = stripped.casefold()
    if _is_valid_hostname(lower):
        return (lower, lower)
    return None


def _is_valid_port(port_text: str) -> bool:
    """Validate a decimal TCP/UDP port string in the range 1..65535."""
    if not port_text.isdigit():
        return False
    port = int(port_text)
    return 1 <= port <= 65535


def _blocked_home_paths() -> tuple[Path, ...]:
    """Compute personal, wallet, and browser profile paths under ``Path.home()``."""
    home = Path.home().resolve(strict=False)
    blocked: list[Path] = [home / name for name in _PERSONAL_TOP_DIRS]
    for parent_parts in _WALLET_PARENTS:
        parent = home.joinpath(*parent_parts) if parent_parts else home
        for wallet_name in _WALLET_DIR_NAMES:
            blocked.append(parent / wallet_name)
    for subparts in _BROWSER_PROFILE_SUBPATHS:
        blocked.append(home.joinpath(*subparts))
    return tuple(blocked)


def _has_secret_component(parts: tuple[str, ...]) -> str | None:
    """Return a denial reason if any path component looks like a secret file."""
    for part in parts:
        lower = part.casefold()
        if lower == ".env" or lower.startswith(".env."):
            return "environment file path is blocked"
        if lower.endswith(_SECRET_NAME_SUFFIXES):
            return "private key or certificate file path is blocked"
        if lower.startswith(_SECRET_NAME_PREFIXES):
            return "credential, secret, or vault file path is blocked"
    return None


class RedAlertSandboxController:
    """Controller for manual-only Red-Alert Sandbox Mode and target isolation."""

    def __init__(self, state_dir: str | Path) -> None:
        """Initialize the controller for the given hub state directory."""
        self.state_dir: Path = Path(state_dir)
        self.state_path: Path = self.state_dir / STATE_FILENAME
        self.audit_path: Path = self.state_dir / AUDIT_FILENAME
        self.workspace_dir: Path = self.state_dir / WORKSPACE_DIRNAME
        self._lock: threading.RLock = threading.RLock()

    def _audit(self, event: str, actor: str, detail: dict[str, str]) -> None:
        """Append one structured JSONL record to the audit log."""
        if event not in _VALID_AUDIT_EVENTS:
            raise ValueError(f"unsupported audit event: {event}")
        safe_actor = _sanitize_target(actor)[:80]
        safe_detail: dict[str, str] = {}
        for key, value in detail.items():
            if key == "target":
                safe_detail[key] = _sanitize_target(value)
            else:
                safe_detail[key] = _CONTROL_CHAR_RE.sub(" ", str(value))[:240]
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": event,
            "actor": safe_actor,
            "detail": safe_detail,
        }
        self.state_dir.mkdir(parents=True, exist_ok=True)
        with self._lock:
            with self.audit_path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")

    def _load_state(
        self,
    ) -> tuple[bool, list[str], list[IPAddress | IPNetwork | str]]:
        """Load persisted state, failing closed to OFF on missing or corrupt files."""
        with self._lock:
            if not self.state_path.exists():
                return (False, [], [])
            try:
                raw_text = self.state_path.read_text(encoding="utf-8")
                data = json.loads(raw_text)
            except (OSError, UnicodeError, ValueError):
                self._audit(
                    "state_corrupt",
                    "system",
                    {"target": STATE_FILENAME, "reason": "unreadable or invalid JSON"},
                )
                return (False, [], [])
            if type(data) is not dict:
                self._audit(
                    "state_corrupt",
                    "system",
                    {"target": STATE_FILENAME, "reason": "state root is not an object"},
                )
                return (False, [], [])
            unknown_keys = set(data) - _ALLOWED_STATE_KEYS
            if unknown_keys:
                self._audit(
                    "state_corrupt",
                    "system",
                    {
                        "target": STATE_FILENAME,
                        "reason": f"unknown keys: {', '.join(sorted(unknown_keys))}",
                    },
                )
                return (False, [], [])
            raw_armed = data.get("red_alert_sandbox_mode", False)
            if type(raw_armed) is not bool:
                self._audit(
                    "state_corrupt",
                    "system",
                    {
                        "target": STATE_FILENAME,
                        "reason": "red_alert_sandbox_mode must be a boolean",
                    },
                )
                return (False, [], [])
            raw_allow = data.get("staging_allowlist", [])
            if type(raw_allow) is not list:
                self._audit(
                    "state_corrupt",
                    "system",
                    {
                        "target": STATE_FILENAME,
                        "reason": "staging_allowlist must be a list",
                    },
                )
                return (False, [], [])
            valid_raw: list[str] = []
            valid_matchers: list[IPAddress | IPNetwork | str] = []
            for item in raw_allow:
                parsed = _parse_allowlist_entry(item) if isinstance(item, str) else None
                if parsed is None:
                    self._audit(
                        "state_corrupt",
                        "system",
                        {
                            "target": _sanitize_target(item),
                            "reason": "invalid staging_allowlist entry ignored",
                        },
                    )
                    continue
                norm, matcher = parsed
                valid_raw.append(norm)
                valid_matchers.append(matcher)
            return (raw_armed, valid_raw, valid_matchers)

    def _save_state(self, armed: bool, staging_allowlist: list[str]) -> None:
        """Atomically persist state using a temporary file and ``os.replace``."""
        self.state_dir.mkdir(parents=True, exist_ok=True)
        payload = {
            "red_alert_sandbox_mode": armed,
            "staging_allowlist": list(staging_allowlist),
        }
        encoded = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.state_dir,
                prefix=".red_alert_",
                suffix=".tmp",
                delete=False,
                newline="\n",
            ) as handle:
                tmp_path = Path(handle.name)
                handle.write(encoded)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, self.state_path)
            tmp_path = None
        finally:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass

    def _build_status(
        self, armed: bool, staging_allowlist: list[str]
    ) -> dict[str, Any]:
        """Build the public status dictionary returned by status and toggle routes."""
        return {
            "red_alert_sandbox_mode": armed,
            "banner": BANNER_TEXT if armed else "",
            "scope": SCOPE_LABEL,
            "staging_allowlist": list(staging_allowlist),
            "theme": "red-alert" if armed else "normal",
        }

    def status(self) -> dict[str, Any]:
        """Return the current sandbox mode status, scope, theme, and allowlist."""
        armed, allowlist, _ = self._load_state()
        return self._build_status(armed, allowlist)

    def is_armed(self) -> bool:
        """Return True if and only if red-alert sandbox mode is currently armed."""
        armed, _, _ = self._load_state()
        return armed

    def arm_from_dashboard(self, payload: object) -> dict[str, Any]:
        """Arm sandbox mode exclusively from a confirmed dashboard HTTP request."""
        with self._lock:
            if type(payload) is not dict:
                reason = "arm payload must be a JSON object"
                self._audit(
                    "refused_arm", "dashboard", {"target": "", "reason": reason}
                )
                raise ValueError(reason)
            extra = set(payload) - {"confirm", "source"}
            if extra:
                reason = f"unexpected fields: {', '.join(sorted(extra))}"
                self._audit(
                    "refused_arm", "dashboard", {"target": "", "reason": reason}
                )
                raise ValueError(reason)
            if payload.get("confirm") is not True:
                reason = "explicit boolean confirm=true is required"
                self._audit(
                    "refused_arm", "dashboard", {"target": "", "reason": reason}
                )
                raise ValueError(reason)
            if payload.get("source") != "dashboard":
                reason = "source must be 'dashboard'"
                self._audit(
                    "refused_arm",
                    _sanitize_target(payload.get("source", "unknown")),
                    {"target": "", "reason": reason},
                )
                raise ValueError(reason)
            _, allowlist, _ = self._load_state()
            self._save_state(True, allowlist)
            self._audit(
                "arm",
                "dashboard",
                {"target": SCOPE_LABEL, "reason": "manual dashboard confirmation"},
            )
            return self._build_status(True, allowlist)

    def disarm_from_dashboard(self, payload: object) -> dict[str, Any]:
        """Disarm sandbox mode from a one-click dashboard HTTP request."""
        with self._lock:
            if type(payload) is not dict:
                reason = "disarm payload must be a JSON object"
                self._audit(
                    "refused_disarm", "dashboard", {"target": "", "reason": reason}
                )
                raise ValueError(reason)
            if set(payload) != {"source"}:
                extra = set(payload) - {"source"}
                reason = (
                    f"unexpected fields: {', '.join(sorted(extra))}"
                    if extra
                    else "source must be 'dashboard'"
                )
                self._audit(
                    "refused_disarm", "dashboard", {"target": "", "reason": reason}
                )
                raise ValueError(reason)
            if payload.get("source") != "dashboard":
                reason = "source must be 'dashboard'"
                self._audit(
                    "refused_disarm",
                    _sanitize_target(payload.get("source", "unknown")),
                    {"target": "", "reason": reason},
                )
                raise ValueError(reason)
            _, allowlist, _ = self._load_state()
            self._save_state(False, allowlist)
            self._audit(
                "disarm",
                "dashboard",
                {"target": SCOPE_LABEL, "reason": "manual dashboard disarm"},
            )
            return self._build_status(False, allowlist)

    def refuse_automated_arm(self, origin: str) -> NoReturn:
        """Always refuse and audit automated attempts to arm sandbox mode."""
        reason = (
            "automated arming is prohibited; manual dashboard confirmation required"
        )
        self._audit(
            "refused_arm",
            origin if isinstance(origin, str) and origin.strip() else "automated",
            {"target": SCOPE_LABEL, "reason": reason},
        )
        raise RedAlertDenied(reason)

    def check_target(
        self,
        target: str,
        *,
        access: str = "read",
        actor: str = "sandbox",
    ) -> TargetDecision:
        """Evaluate whether a network or filesystem target is allowed.

        Every invocation is audited as either ``target_allowed`` or
        ``target_blocked``.
        """
        armed, _, matchers = self._load_state()
        if not armed:
            return self._record_decision(
                False,
                "sandbox mode is not armed",
                "",
                target,
                actor,
            )
        if not isinstance(target, str):
            return self._record_decision(
                False,
                "target must be a string",
                "",
                target,
                actor,
            )
        cleaned = target.strip()
        if not cleaned or _CONTROL_CHAR_RE.search(cleaned):
            return self._record_decision(
                False,
                "empty or control-character target is blocked",
                "",
                target,
                actor,
            )

        decision = self._evaluate_target(cleaned, access=access, matchers=matchers)
        return self._record_decision(
            decision.allowed,
            decision.reason,
            decision.normalized,
            cleaned,
            actor,
        )

    def _record_decision(
        self,
        allowed: bool,
        reason: str,
        normalized: str,
        target: object,
        actor: str,
    ) -> TargetDecision:
        """Audit and return a ``TargetDecision``."""
        event = "target_allowed" if allowed else "target_blocked"
        self._audit(event, actor, {"target": str(target), "reason": reason})
        return TargetDecision(allowed=allowed, reason=reason, normalized=normalized)

    def _evaluate_target(
        self,
        target: str,
        *,
        access: str,
        matchers: list[IPAddress | IPNetwork | str],
    ) -> TargetDecision:
        """Classify a non-empty target string and delegate to the matching checker."""
        if target.startswith(("\\\\", "//")):
            return TargetDecision(False, "UNC or device path is blocked", target)
        if _SCHEME_PREFIX_RE.match(target):
            return self._check_url(target, matchers)
        if (
            _WINDOWS_DRIVE_RE.match(target)
            or target.startswith(("/", "./", "../", "~"))
            or target in (".", "..")
            or "/" in target
            or "\\" in target
        ):
            return self._check_filesystem_path(target, access=access)
        colon_match = _NON_HTTP_COLON_RE.match(target)
        if colon_match is not None and target.count(":") == 1:
            suffix = colon_match.group(1)
            if not _is_valid_port(suffix):
                return TargetDecision(False, "non-http scheme is blocked", target)
        return self._check_host_or_port(target, matchers)

    def _check_url(
        self, url: str, matchers: list[IPAddress | IPNetwork | str]
    ) -> TargetDecision:
        """Validate an HTTP/HTTPS URL and check its host against isolation rules."""
        parsed = urlsplit(url)
        scheme = parsed.scheme.casefold()
        if scheme not in ("http", "https"):
            return TargetDecision(False, f"non-http scheme '{scheme}' is blocked", "")
        if not parsed.netloc:
            return TargetDecision(False, "URL missing host", "")
        if "\\" in parsed.netloc:
            return TargetDecision(False, "backslash in URL authority is blocked", "")
        if (
            "@" in parsed.netloc
            or parsed.username is not None
            or parsed.password is not None
        ):
            return TargetDecision(False, "URL with userinfo is blocked", "")
        try:
            port = parsed.port
        except ValueError:
            return TargetDecision(False, "URL has invalid port", "")
        if port is not None and not 1 <= port <= 65535:
            return TargetDecision(False, "URL port out of range", "")
        host = parsed.hostname
        if not host:
            return TargetDecision(False, "URL missing valid hostname", "")
        host_decision = self._check_network_host(host, matchers)
        if not host_decision.allowed:
            return host_decision
        port_part = f":{port}" if port is not None else ""
        net_host = (
            f"[{host_decision.normalized}]"
            if ":" in host_decision.normalized
            else host_decision.normalized
        )
        normalized = f"{scheme}://{net_host}{port_part}{parsed.path or '/'}"
        return TargetDecision(True, host_decision.reason, normalized)

    def _check_host_or_port(
        self, target: str, matchers: list[IPAddress | IPNetwork | str]
    ) -> TargetDecision:
        """Parse a bare host, bare IP, or ``host:port`` expression and check it."""
        host = target
        port_part = ""
        bracket_match = _BRACKETED_IPV6_RE.fullmatch(target)
        if bracket_match is not None:
            host = bracket_match.group(1)
            port_text = bracket_match.group(2)
            if port_text is not None:
                if not _is_valid_port(port_text):
                    return TargetDecision(False, "invalid port", target)
                port_part = f":{int(port_text)}"
        elif target.count(":") == 1:
            hp_match = _HOST_PORT_RE.fullmatch(target)
            if hp_match is None:
                return TargetDecision(False, "invalid host or port", target)
            host, port_text = hp_match.group(1), hp_match.group(2)
            if not _is_valid_port(port_text):
                return TargetDecision(False, "invalid port", target)
            port_part = f":{int(port_text)}"
        decision = self._check_network_host(host, matchers)
        if not decision.allowed:
            return decision
        norm_host = decision.normalized
        if port_part:
            wrapped = f"[{norm_host}]" if ":" in norm_host else norm_host
            return TargetDecision(True, decision.reason, f"{wrapped}{port_part}")
        return decision

    def _check_network_host(
        self, raw_host: str, matchers: list[IPAddress | IPNetwork | str]
    ) -> TargetDecision:
        """Enforce loopback, staging allowlist, and hard-block rules for a host/IP."""
        if not raw_host or "%" in raw_host or any(ch.isspace() for ch in raw_host):
            return TargetDecision(
                False, "invalid hostname or zone identifier", raw_host
            )
        if ".." in raw_host:
            return TargetDecision(False, "malformed hostname", raw_host)
        host = raw_host[:-1] if raw_host.endswith(".") else raw_host
        if not host:
            return TargetDecision(False, "empty hostname", raw_host)
        if _is_obfuscated_ip(host):
            return TargetDecision(False, "obfuscated IP address is blocked", host)

        try:
            ip_obj = _unwrap_ip(ipaddress.ip_address(host))
        except ValueError:
            ip_obj = None

        if ip_obj is not None:
            return self._check_ip(ip_obj, matchers)

        lower = host.casefold()
        if not _is_valid_hostname(lower):
            return TargetDecision(False, "invalid hostname syntax", lower)
        if _is_tailscale_host(lower):
            return TargetDecision(
                False, "Tailscale domain (.ts.net) is always blocked", lower
            )
        if lower == "localhost":
            return TargetDecision(True, "loopback hostname allowed", "localhost")
        if _is_public_domain(lower):
            return TargetDecision(False, "public domain is always blocked", lower)
        if lower in matchers:
            return TargetDecision(True, "allowlisted staging hostname allowed", lower)
        return TargetDecision(
            False, "non-loopback hostname is not in staging_allowlist", lower
        )

    def _check_ip(
        self, ip_obj: IPAddress, matchers: list[IPAddress | IPNetwork | str]
    ) -> TargetDecision:
        """Apply IP-level isolation policy to a validated, unwrapped IP object."""
        ip_str = str(ip_obj)
        if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _TAILSCALE_NET:
            return TargetDecision(
                False, "Tailscale CGNAT range (100.64.0.0/10) is always blocked", ip_str
            )
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj in _TAILSCALE_NET_V6:
            return TargetDecision(
                False,
                "Tailscale IPv6 range (fd7a:115c:a1e0::/48) is always blocked",
                ip_str,
            )
        if ip_obj.is_loopback:
            return TargetDecision(True, "loopback IP allowed", ip_str)
        if any(
            ip_obj.version == net.version and ip_obj in net
            for net in _STAGING_PRIVATE_NETS
        ):
            if self._ip_allowlisted(ip_obj, matchers):
                return TargetDecision(True, "allowlisted staging IP allowed", ip_str)
            return TargetDecision(
                False, "private or link-local IP is not in staging_allowlist", ip_str
            )
        return TargetDecision(
            False, "public or non-staging IP is always blocked", ip_str
        )

    @staticmethod
    def _ip_allowlisted(
        ip_obj: IPAddress, matchers: list[IPAddress | IPNetwork | str]
    ) -> bool:
        """Return True if an IP matches an allowlisted exact IP or CIDR network."""
        for matcher in matchers:
            if isinstance(matcher, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
                if ip_obj == matcher:
                    return True
            elif isinstance(matcher, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
                if ip_obj.version == matcher.version and ip_obj in matcher:
                    return True
        return False

    def _check_filesystem_path(self, raw_path: str, *, access: str) -> TargetDecision:
        """Enforce read-only dedicated workspace boundary and personal/secret blocks."""
        if raw_path.startswith(("\\\\", "//")):
            return TargetDecision(False, "UNC or device path is blocked", raw_path)
        raw_parts = tuple(part for part in re.split(r"[/\\]+", raw_path) if part)
        # Reject NTFS alternate data streams (e.g. "notes.txt:hidden") which can
        # smuggle secret content behind an innocuous workspace file name. Only a
        # leading drive designator such as "C:" may contain a colon.
        stream_scan = raw_path[2:] if _WINDOWS_DRIVE_RE.match(raw_path) else raw_path
        if ":" in stream_scan:
            return TargetDecision(
                False, "alternate data stream or colon in path is blocked", raw_path
            )
        raw_secret_reason = _has_secret_component(raw_parts)
        if raw_secret_reason is not None:
            return TargetDecision(False, raw_secret_reason, raw_path)

        expanded = Path(raw_path).expanduser()
        resolved = expanded.resolve(strict=False)
        norm_resolved = str(resolved)

        resolved_secret_reason = _has_secret_component(resolved.parts)
        if resolved_secret_reason is not None:
            return TargetDecision(False, resolved_secret_reason, norm_resolved)

        for blocked in _blocked_home_paths():
            if _is_within(resolved, blocked):
                return TargetDecision(
                    False,
                    "personal, wallet, or browser profile path is blocked",
                    norm_resolved,
                )

        workspace = self.workspace_dir.resolve(strict=False)
        if not _is_within(resolved, workspace):
            return TargetDecision(
                False,
                "path is outside the dedicated red_alert_workspace",
                norm_resolved,
            )

        if access != "read":
            return TargetDecision(
                False,
                "sandbox workspace is read-only; writes are denied",
                norm_resolved,
            )

        return TargetDecision(True, "sandbox workspace read allowed", norm_resolved)
