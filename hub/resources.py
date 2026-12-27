"""Read-only laptop telemetry and latched admission control."""

from dataclasses import dataclass
import ctypes
import os
import subprocess
import math

OLLAMA_NUM_PARALLEL = 3
OLLAMA_MAX_LOADED_MODELS = 1
NUM_CTX = 8192
MAX_NUM_CTX = 16384


@dataclass(frozen=True)
class Sample:
    temperature: float | None
    ram_percent: float | None
    vram_mib: int | None = None


def ram_percent():
    if os.name != "nt":
        return None

    class Memory(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong)] + [
            (name, ctypes.c_ulonglong)
            for name in (
                "total",
                "avail",
                "page",
                "page_avail",
                "virtual",
                "virtual_avail",
                "extended",
            )
        ]

    memory = Memory()
    memory.length = ctypes.sizeof(memory)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(memory)):
        return None
    return float(memory.load)


def poll(run=subprocess.run, ram=ram_percent):
    temperature = vram = None
    try:
        output = run(
            [
                "nvidia-smi",
                "--query-gpu=temperature.gpu,memory.total",
                "--format=csv,noheader,nounits",
            ],
            capture_output=True,
            text=True,
            timeout=3,
            check=True,
        )
        values = [
            line.split(",") for line in output.stdout.splitlines() if line.strip()
        ]
        temperature = max(float(row[0]) for row in values)
        vram = min(int(row[1]) for row in values)
    except (OSError, subprocess.SubprocessError, ValueError, IndexError):
        pass
    return Sample(temperature, ram(), vram)


class ResourceGuard:
    def __init__(self, sensor=poll, threshold=79):
        if not 78 <= threshold <= 80:
            raise ValueError("thermal threshold must be 78–80")
        self.sensor = sensor
        self.threshold = threshold
        self.hot = True

    def ollama_settings(self, configured_ctx=NUM_CTX):
        sample = self.sensor()
        if (
            sample.vram_mib is None
            or sample.vram_mib <= 0
            or sample.ram_percent is None
            or not 0 <= sample.ram_percent < 70
        ):
            raise RuntimeError("hardware profile unavailable")
        if sample.vram_mib < 12288:
            return {
                "OLLAMA_NUM_PARALLEL": 1,
                "OLLAMA_MAX_LOADED_MODELS": 1,
                "num_ctx": min(4096, configured_ctx),
            }
        return {
            "OLLAMA_NUM_PARALLEL": OLLAMA_NUM_PARALLEL,
            "OLLAMA_MAX_LOADED_MODELS": OLLAMA_MAX_LOADED_MODELS,
            "num_ctx": configured_ctx,
        }

    def allowed(self):
        sample = self.sensor()
        if (
            sample.temperature is None
            or sample.ram_percent is None
            or not math.isfinite(sample.temperature)
            or not math.isfinite(sample.ram_percent)
            or not 0 <= sample.ram_percent <= 100
            or not 0 <= sample.temperature <= 120
        ):
            return False
        if sample.temperature >= self.threshold:
            self.hot = True
        elif sample.temperature < 70:
            self.hot = False
        return not self.hot and sample.ram_percent < 70

    def must_pause(self):
        sample = self.sensor()
        if (
            sample.temperature is None
            or sample.ram_percent is None
            or not math.isfinite(sample.temperature)
            or not math.isfinite(sample.ram_percent)
        ):
            return True
        if sample.temperature >= self.threshold:
            self.hot = True
        elif sample.temperature < 70:
            self.hot = False
        return (
            self.hot
            or not 0 <= sample.ram_percent < 80
            or not 0 <= sample.temperature <= 120
        )
