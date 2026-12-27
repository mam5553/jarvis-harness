"""Clean-desk local Ollama runner. Importing this module starts nothing."""

from dataclasses import dataclass
import ctypes
import json
import math
from pathlib import Path
import shutil
import subprocess
import sys
import threading
from urllib import error, request
from urllib.parse import urlparse

from hub.contracts import Tier
from hub.providers.node_pool import (
    SECONDARY,
    NodePool,
    NodePoolDenied,
    model_billions,
    require_private_transport,
    validate_endpoint,
)


_GPU_VRAM_MIB = 6144
_CLEAN_ENV = {
    "OLLAMA_MAX_LOADED_MODELS": "1",
    "OLLAMA_NUM_PARALLEL": "1",
    "OLLAMA_FLASH_ATTENTION": "1",
    "OLLAMA_KV_CACHE_TYPE": "q8_0",
    "OLLAMA_KEEP_ALIVE": "5m",
}


class RunnerBusyError(RuntimeError):
    """Another heavy inference already holds the single-flight lock."""


class RunnerSafetyError(RuntimeError):
    """Thermal, memory, or lite-mode policy refused the inference."""

    def __init__(self, decision=None, *, reason=None):
        self.decision = decision
        if reason is None and decision is not None:
            reason = decision.action
        self.reason = reason if type(reason) is str and reason else "blocked"
        super().__init__(self.reason)


def clean_desk_profile():
    """Secondary CUDA desk with one loaded model and q8 KV cache."""
    return {
        "gpu_vram_mib": _GPU_VRAM_MIB,
        "safe_vram_ceiling_mib": 5500,
        "system_ram_gb": 64,
        "min_free_ram_gb": 4.0,
        "throttle_temp_c": 80.0,
        "hard_stop_temp_c": 85.0,
        "default_num_ctx": 4096,
        "max_num_ctx": 8192,
        "recommended_env": dict(_CLEAN_ENV),
    }


def lite_mode_profile():
    """Tighter ceilings for sharing the laptop during foreground work."""
    return {
        "mode": "lite",
        "single_local_node_only": True,
        "max_model_billions": 8.0,
        "safe_vram_ceiling_mib": 3584,
        "min_free_ram_gb": 12.0,
        "throttle_temp_c": 75.0,
        "hard_stop_temp_c": 82.0,
        "default_num_ctx": 2048,
        "max_num_ctx": 4096,
        "keep_alive": "2m",
    }


def _finite(value):
    if type(value) is bool or type(value) not in (int, float):
        return None
    number = float(value)
    if not math.isfinite(number):
        return None
    return number


@dataclass(frozen=True)
class HardwareTelemetry:
    gpu_temp_c: float | None
    vram_used_mib: int | None
    vram_total_mib: int | None
    free_ram_gb: float | None
    source: str = "probe"

    def __post_init__(self):
        temp = _finite(self.gpu_temp_c) if self.gpu_temp_c is not None else None
        free = _finite(self.free_ram_gb) if self.free_ram_gb is not None else None
        if self.gpu_temp_c is not None and temp is None:
            raise ValueError("invalid telemetry")
        if self.free_ram_gb is not None and free is None:
            raise ValueError("invalid telemetry")
        object.__setattr__(self, "gpu_temp_c", temp)
        object.__setattr__(self, "free_ram_gb", free)
        for name in ("vram_used_mib", "vram_total_mib"):
            value = getattr(self, name)
            if value is not None and (type(value) is not int or value < 0):
                raise ValueError("invalid telemetry")
        if type(self.source) is not str or not self.source.strip():
            raise ValueError("invalid telemetry source")


@dataclass(frozen=True)
class SafetyDecision:
    allowed: bool
    action: str
    reasons: tuple[str, ...]
    telemetry: HardwareTelemetry

    def __post_init__(self):
        if self.action not in {"allow", "throttle", "hard_stop"}:
            raise ValueError("invalid safety action")
        if self.allowed != (self.action == "allow"):
            raise ValueError("invalid safety decision")
        if type(self.reasons) is not tuple or any(
            type(item) is not str or not item for item in self.reasons
        ):
            raise ValueError("invalid safety reasons")
        if type(self.telemetry) is not HardwareTelemetry:
            raise ValueError("telemetry required")

    def to_dict(self):
        sample = self.telemetry
        return {
            "allowed": self.allowed,
            "action": self.action,
            "reasons": list(self.reasons),
            "telemetry": {
                "gpu_temp_c": sample.gpu_temp_c,
                "vram_used_mib": sample.vram_used_mib,
                "vram_total_mib": sample.vram_total_mib,
                "free_ram_gb": sample.free_ram_gb,
                "source": sample.source,
            },
        }


def evaluate_hardware_safety(telemetry, profile=None):
    """Allow, throttle, or hard-stop from the active VRAM and thermal profile."""
    if type(telemetry) is not HardwareTelemetry:
        raise TypeError("telemetry required")
    chosen = clean_desk_profile() if profile is None else profile
    reasons = []
    action = "allow"
    temp = telemetry.gpu_temp_c
    if temp is None or not 0 <= temp <= 120:
        action = "hard_stop"
        reasons.append("gpu_temp_unavailable")
    if temp is not None and temp >= chosen["hard_stop_temp_c"]:
        action = "hard_stop"
        reasons.append("gpu_temp_hard_stop")
    elif (
        temp is not None and temp >= chosen["throttle_temp_c"] and action != "hard_stop"
    ):
        action = "throttle"
        reasons.append("gpu_temp_throttle")
    used = telemetry.vram_used_mib
    total = telemetry.vram_total_mib
    if used is None or total is None or total <= 0 or used > total:
        action = "hard_stop"
        reasons.append("vram_unavailable")
    elif used >= total:
        action = "hard_stop"
        reasons.append("vram_ceiling")
    if used is not None and used >= chosen["safe_vram_ceiling_mib"]:
        reasons.append("vram_ceiling")
        physical = (
            total
            if total is not None and total > 0
            else chosen.get("gpu_vram_mib", _GPU_VRAM_MIB)
        )
        if used >= physical or (total is not None and used >= total):
            action = "hard_stop"
        elif action != "hard_stop":
            action = "throttle"
    free = telemetry.free_ram_gb
    if free is not None and free < chosen["min_free_ram_gb"]:
        reasons.append("ram_headroom_low")
        if action == "allow":
            action = "throttle"
    if action == "allow":
        reasons = []
    return SafetyDecision(action == "allow", action, tuple(reasons), telemetry)


def safe_hardware_probe(probe):
    """Convert unavailable or malformed samples into a denied sample."""
    try:
        sample = probe()
        if type(sample) is HardwareTelemetry:
            return sample
    except Exception:
        pass
    return HardwareTelemetry(None, None, None, None, "unavailable")


def _windows_free_ram_gb():
    class MemoryStatus(ctypes.Structure):
        _fields_ = (
            ("dwLength", ctypes.c_ulong),
            ("dwMemoryLoad", ctypes.c_ulong),
            ("ullTotalPhys", ctypes.c_ulonglong),
            ("ullAvailPhys", ctypes.c_ulonglong),
            ("ullTotalPageFile", ctypes.c_ulonglong),
            ("ullAvailPageFile", ctypes.c_ulonglong),
            ("ullTotalVirtual", ctypes.c_ulonglong),
            ("ullAvailVirtual", ctypes.c_ulonglong),
            ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
        )

    status = MemoryStatus()
    status.dwLength = ctypes.sizeof(MemoryStatus)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GlobalMemoryStatusEx.argtypes = [ctypes.POINTER(MemoryStatus)]
    kernel.GlobalMemoryStatusEx.restype = ctypes.c_int
    if not kernel.GlobalMemoryStatusEx(ctypes.byref(status)):
        return None
    return status.ullAvailPhys / (1024**3)


def _free_ram_gb():
    if sys.platform == "win32":
        return _windows_free_ram_gb()
    meminfo = Path("/proc/meminfo")
    if not meminfo.is_file():
        return None
    for line in meminfo.read_text(encoding="utf-8").splitlines():
        if line.startswith("MemAvailable:"):
            return float(line.split()[1]) / (1024 * 1024)
    return None


def _nvidia_sample():
    binary = shutil.which("nvidia-smi")
    if not binary:
        return None, None, None
    options = {
        "capture_output": True,
        "text": True,
        "timeout": 2,
        "shell": False,
        "check": False,
    }
    if sys.platform == "win32":
        options["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    completed = subprocess.run(
        [
            binary,
            "--query-gpu=temperature.gpu,memory.used,memory.total",
            "--format=csv,noheader,nounits",
        ],
        **options,
    )
    if completed.returncode != 0 or not completed.stdout.strip():
        return None, None, None
    parts = [
        item.strip() for item in completed.stdout.strip().splitlines()[0].split(",")
    ]
    if len(parts) < 3:
        return None, None, None
    temp = float(parts[0])
    used = int(float(parts[1]))
    total = int(float(parts[2]))
    if not math.isfinite(temp) or used < 0 or total < 0:
        return None, None, None
    return temp, used, total


def probe_hardware_telemetry():
    """Optional live sample. Missing tools yield None fields and never raise."""
    temp = used = total = None
    source = "probe"
    try:
        temp, used, total = _nvidia_sample()
        if temp is not None or used is not None:
            source = "nvidia-smi"
    except (OSError, subprocess.TimeoutExpired, ValueError):
        temp = used = total = None
    free = None
    try:
        free = _free_ram_gb()
    except (OSError, ValueError, AttributeError):
        free = None
    if free is not None and source == "probe":
        source = "os-memory"
    try:
        return HardwareTelemetry(temp, used, total, free, source)
    except ValueError:
        return HardwareTelemetry(None, None, None, None, "probe")


class _DenyRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("redirect denied")


def post_generate(endpoint, payload, timeout):
    """POST /api/generate to a validated loopback or private endpoint.

    No Authorization header and no API key are attached. Redirects are refused.
    """
    base = validate_endpoint(endpoint)
    target = base + "/api/generate"
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    outgoing = request.Request(target, data=raw, method="POST")
    outgoing.add_header("Content-Type", "application/json")
    outgoing.add_header("Accept", "application/json")
    opener = request.build_opener(
        request.ProxyHandler({}), _DenyRedirect, request.HTTPHandler
    )
    try:
        with opener.open(outgoing, timeout=timeout) as response:
            body = response.read(1_048_576)
    except error.HTTPError as exc:
        raise RuntimeError("ollama request failed") from exc
    except error.URLError as exc:
        raise RuntimeError("ollama unreachable") from exc
    except ValueError:
        raise
    try:
        parsed = json.loads(body.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise RuntimeError("ollama response invalid") from exc
    if type(parsed) is not dict:
        raise RuntimeError("ollama response invalid")
    return parsed


class LocalOllamaRunner:
    """Single-flight local generate path with a hardware safety gate."""

    def __init__(
        self,
        pool: NodePool | None = None,
        telemetry_probe=None,
        http_transport=None,
        profile: dict | None = None,
        lite_mode: bool = False,
    ):
        if pool is None:
            pool = NodePool()
        if type(pool) is not NodePool:
            raise TypeError("NodePool required")
        if telemetry_probe is not None and not callable(telemetry_probe):
            raise TypeError("telemetry probe must be callable")
        if http_transport is not None and not callable(http_transport):
            raise TypeError("http transport must be callable")
        if type(lite_mode) is not bool:
            raise ValueError("lite mode flag required")
        if profile is not None and type(profile) is not dict:
            raise ValueError("profile must be a dict")
        self.pool = pool
        self._probe = telemetry_probe or probe_hardware_telemetry
        self._transport = http_transport or post_generate
        self._profile = None if profile is None else _copy_profile(profile)
        self.lite_mode = lite_mode
        self._flight = threading.Lock()
        self._stats = threading.RLock()
        self.active_inferences = 0
        self.total_completed = 0
        self.total_blocked_safety = 0
        self.total_blocked_busy = 0
        self.last_decision = None

    def mode_guard(self):
        """Hold mode stable across a coordinated runtime operation."""
        return self._stats

    def set_lite_mode(self, enabled: bool) -> dict:
        if type(enabled) is not bool:
            raise ValueError("lite mode flag required")
        with self._stats:
            self.lite_mode = enabled
        return {"lite_mode": enabled, "active_profile": self.active_profile()}

    def _base_profile(self):
        if self._profile is None:
            return clean_desk_profile()
        return _copy_profile(self._profile)

    def active_profile(self):
        if self.lite_mode:
            return lite_mode_profile()
        return self._base_profile()

    def _reject_safety(self, decision=None, *, reason=None):
        with self._stats:
            self.total_blocked_safety += 1
            if decision is not None:
                self.last_decision = decision
        if decision is not None:
            raise RunnerSafetyError(decision)
        raise RunnerSafetyError(reason=reason)

    def _select_node(self, model, task_kind, lite_mode):
        if lite_mode:
            node = next(
                (item for item in self.pool.nodes if item.name == SECONDARY),
                None,
            )
            if node is None:
                self._reject_safety(reason="lite_mode_local_node_missing")
            endpoint = validate_endpoint(node.endpoint)
            if urlparse(endpoint).hostname != "127.0.0.1":
                self._reject_safety(reason="lite_mode_requires_loopback_node")
            self.pool.refresh()
            if not self.pool._supports(node, model, model_billions(model)):
                self._reject_safety(reason="lite_mode_node_unavailable")
            return node
        decision = self.pool.route(model, tier=Tier.PRIVATE, task_kind=task_kind)
        if decision.kind != "local" or decision.node is None:
            raise NodePoolDenied("local node required")
        validate_endpoint(decision.node.endpoint)
        return decision.node

    def _bounded_num_ctx(self, num_ctx, profile):
        if num_ctx is None:
            return profile["default_num_ctx"]
        if type(num_ctx) is not int or num_ctx < 1:
            raise ValueError("invalid num_ctx")
        ceiling = profile["max_num_ctx"]
        if num_ctx > ceiling:
            return ceiling
        return num_ctx

    def _keep_alive(self, profile):
        if type(profile.get("keep_alive")) is str and profile["keep_alive"]:
            return profile["keep_alive"]
        env = profile.get("recommended_env")
        if type(env) is dict and type(env.get("OLLAMA_KEEP_ALIVE")) is str:
            return env["OLLAMA_KEEP_ALIVE"]
        raise ValueError("keep alive required")

    def run_generate(
        self,
        model,
        prompt,
        task_kind="general",
        privacy="private",
        num_ctx=None,
        timeout=15.0,
    ):
        if type(model) is not str or not model.strip():
            raise NodePoolDenied("invalid model")
        if "deepseek" in model.casefold():
            raise NodePoolDenied("DeepSeek denied")
        if type(prompt) is not str:
            raise ValueError("invalid prompt")
        if type(task_kind) is not str or not task_kind.strip():
            raise NodePoolDenied("invalid task kind")
        if privacy not in {"private", "ops", "public"}:
            raise ValueError("invalid privacy")
        if (
            type(timeout) not in (int, float)
            or type(timeout) is bool
            or not timeout > 0
        ):
            raise ValueError("invalid timeout")
        lite_mode = self.lite_mode
        profile = lite_mode_profile() if lite_mode else self._base_profile()
        if lite_mode:
            size = model_billions(model)
            if size is None or size > profile["max_model_billions"]:
                self._reject_safety(reason="lite_mode_model_too_large")
        node = self._select_node(model, task_kind, lite_mode)
        endpoint = require_private_transport(node.endpoint)
        sample = safe_hardware_probe(self._probe)
        if self.lite_mode and not lite_mode:
            lite_mode = True
            profile = lite_mode_profile()
            size = model_billions(model)
            if size is None or size > profile["max_model_billions"]:
                self._reject_safety(reason="lite_mode_model_too_large")
            node = self._select_node(model, task_kind, lite_mode)
            endpoint = require_private_transport(node.endpoint)
        decision = evaluate_hardware_safety(sample, profile)
        with self._stats:
            self.last_decision = decision
        if not decision.allowed:
            self._reject_safety(decision)
        bounded = self._bounded_num_ctx(num_ctx, profile)
        payload = {
            "model": model,
            "prompt": prompt,
            "stream": False,
            "keep_alive": self._keep_alive(profile),
            "options": {"num_ctx": bounded},
        }
        if not self._flight.acquire(blocking=False):
            with self._stats:
                self.total_blocked_busy += 1
            raise RunnerBusyError("runner busy")
        try:
            with self._stats:
                mode_changed = self.lite_mode and not lite_mode
                if not mode_changed:
                    self.active_inferences = 1
            if mode_changed:
                self._reject_safety(reason="lite_mode_changed")
            try:
                result = self._transport(endpoint, payload, float(timeout))
            finally:
                with self._stats:
                    self.active_inferences = 0
            if type(result) is not dict:
                raise RuntimeError("ollama response invalid")
            with self._stats:
                self.total_completed += 1
            return result
        finally:
            self._flight.release()

    def safety_decision(self):
        return evaluate_hardware_safety(
            safe_hardware_probe(self._probe), self.active_profile()
        )

    def status(self):
        with self._stats:
            lite = self.lite_mode
            decision = (
                None if self.last_decision is None else self.last_decision.to_dict()
            )
            snapshot = {
                "lite_mode": lite,
                "safety_decision": decision,
                "active_inferences": self.active_inferences,
                "single_flight_max": 1,
                "counters": {
                    "total_completed": self.total_completed,
                    "total_blocked_safety": self.total_blocked_safety,
                    "total_blocked_busy": self.total_blocked_busy,
                },
                "zero_api_keys_required": True,
            }
        snapshot["active_profile"] = (
            lite_mode_profile() if lite else self._base_profile()
        )
        snapshot["clean_desk_profile"] = clean_desk_profile()
        snapshot["lite_mode_profile"] = lite_mode_profile()
        return snapshot


def _copy_profile(profile):
    copied = dict(profile)
    env = copied.get("recommended_env")
    if type(env) is dict:
        copied["recommended_env"] = dict(env)
    return copied
