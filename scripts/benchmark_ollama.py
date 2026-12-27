"""Benchmark local Ollama on the local GPU.

Loopback only. Aborts fail-closed when GPU thermal or RAM telemetry is missing
or the GPU is at or above the thermal threshold. Nothing runs on import.
"""

import argparse
from datetime import datetime
import json
import math
from pathlib import Path
import subprocess
import sys
import time
import urllib.request
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from hub import resources  # noqa: E402

DEFAULT_URL = "http://127.0.0.1:11434"
LOOPBACK_HOSTS = {"127.0.0.1", "localhost"}
HARDWARE = "local GPU"
BASELINE = ROOT / "docs" / "HARDWARE_BASELINE.md"
DEFAULT_PROMPT = "Reply with one short sentence about laptop hardware."


class BenchmarkAbort(RuntimeError):
    """Raised when the benchmark must stop for safety or missing telemetry."""


def validate_url(url):
    parts = urlsplit(url)
    try:
        port = parts.port
    except ValueError:
        port = -1
    if (
        parts.scheme != "http"
        or parts.hostname not in LOOPBACK_HOSTS
        or port != 11434
        or parts.username is not None
        or parts.password is not None
        or parts.path not in ("", "/")
        or parts.query
        or parts.fragment
    ):
        raise ValueError(
            "Ollama URL must be http://127.0.0.1:11434 or http://localhost:11434"
        )
    return "http://" + parts.hostname + ":11434"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise BenchmarkAbort("Ollama redirect refused")


def http_json(base, path, payload=None, timeout=300):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        base + path,
        data=data,
        headers={"Content-Type": "application/json"} if data else {},
        method="POST" if data else "GET",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    with opener.open(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def vram_used_mib(run=subprocess.run):
    try:
        output = run(
            ["nvidia-smi", "--query-gpu=memory.used", "--format=csv,noheader,nounits"],
            capture_output=True,
            text=True,
            timeout=3,
            check=True,
        )
        values = [int(line) for line in output.stdout.splitlines() if line.strip()]
        return max(values) if values else None
    except (OSError, subprocess.SubprocessError, ValueError):
        return None


def check_safe(guard):
    sample = guard.sensor()
    if guard.must_pause():
        temp = sample.temperature
        if temp is None or sample.ram_percent is None:
            raise BenchmarkAbort("telemetry unavailable; aborting fail-closed")
        raise BenchmarkAbort(
            "resource guard paused (GPU "
            + format(temp, ".0f")
            + " C, threshold "
            + str(guard.threshold)
            + " C, RAM "
            + format(sample.ram_percent, ".0f")
            + "%)"
        )
    return sample


def tokens_per_second(eval_count, eval_duration_ns):
    if not eval_count or not eval_duration_ns or eval_duration_ns <= 0:
        return None
    return eval_count / (eval_duration_ns / 1e9)


def pick_model(tags, requested):
    names = [m.get("name") for m in tags.get("models", []) if m.get("name")]
    if requested:
        if requested not in names:
            raise BenchmarkAbort("model not installed locally: " + requested)
        return requested
    if not names:
        raise BenchmarkAbort("no local Ollama models installed")
    return names[0]


def benchmark(
    url=DEFAULT_URL,
    model=None,
    prompt=DEFAULT_PROMPT,
    runs=3,
    threshold=79,
    num_predict=128,
    sensor=None,
    http=None,
    vram=None,
    clock=time.perf_counter,
):
    base = validate_url(url)
    if not 1 <= runs <= 20:
        raise ValueError("runs must be between 1 and 20")
    sensor = sensor or resources.poll
    http = http or http_json
    vram = vram or vram_used_mib
    guard = resources.ResourceGuard(sensor=sensor, threshold=threshold)
    try:
        settings = guard.ollama_settings()
    except RuntimeError as error:
        raise BenchmarkAbort(str(error)) from error
    check_safe(guard)
    chosen = pick_model(http(base, "/api/tags"), model)
    results = []
    peak_temp = None
    peak_vram = None
    for index in range(runs + 1):
        sample = check_safe(guard)
        peak_temp = max(peak_temp or 0, sample.temperature)
        started = clock()
        reply = http(
            base,
            "/api/generate",
            {
                "model": chosen,
                "prompt": prompt,
                "stream": False,
                "options": {
                    "num_ctx": settings["num_ctx"],
                    "num_predict": num_predict,
                },
            },
        )
        latency = clock() - started
        sample = check_safe(guard)
        peak_temp = max(peak_temp, sample.temperature)
        used = vram()
        if used is not None:
            peak_vram = max(peak_vram or 0, used)
        if index == 0:
            continue  # warm-up load is excluded from timing
        total_ns = reply.get("total_duration")
        results.append(
            {
                "tokens_per_second": tokens_per_second(
                    reply.get("eval_count"), reply.get("eval_duration")
                ),
                "latency_s": (total_ns / 1e9) if total_ns else latency,
                "load_s": (reply.get("load_duration") or 0) / 1e9,
                "eval_count": reply.get("eval_count"),
            }
        )
    speeds = [r["tokens_per_second"] for r in results if r["tokens_per_second"]]
    latencies = [r["latency_s"] for r in results]
    return {
        "recorded": datetime.now().astimezone().isoformat(timespec="seconds"),
        "hardware": HARDWARE,
        "url": base,
        "model": chosen,
        "runs": len(results),
        "num_ctx": settings["num_ctx"],
        "threshold": threshold,
        "avg_tokens_per_second": sum(speeds) / len(speeds) if speeds else None,
        "avg_latency_s": sum(latencies) / len(latencies),
        "min_latency_s": min(latencies),
        "peak_vram_used_mib": peak_vram,
        "vram_total_mib": sample.vram_mib,
        "peak_gpu_temp_c": peak_temp,
        "results": results,
    }


def _fmt(value, digits=2):
    if value is None or (isinstance(value, float) and not math.isfinite(value)):
        return "n/a"
    return format(value, "." + str(digits) + "f")


def format_baseline(report):
    return "\n".join(
        [
            "# Hardware Baseline (local Ollama)",
            "",
            "Generated by 'python scripts/benchmark_ollama.py --write-baseline'.",
            "Warm-up load excluded; measured runs only.",
            "",
            "| Field | Value |",
            "| --- | --- |",
            "| Recorded | " + report["recorded"] + " |",
            "| Hardware | " + report["hardware"] + " |",
            "| Model | " + report["model"] + " |",
            "| Measured runs | " + str(report["runs"]) + " |",
            "| Context (num_ctx) | " + str(report["num_ctx"]) + " |",
            "| Avg tokens/sec | " + _fmt(report["avg_tokens_per_second"]) + " |",
            "| Avg latency (s) | " + _fmt(report["avg_latency_s"], 3) + " |",
            "| Best latency (s) | " + _fmt(report["min_latency_s"], 3) + " |",
            "| Peak VRAM used (MiB) | " + _fmt(report["peak_vram_used_mib"], 0) + " |",
            "| VRAM total (MiB) | " + _fmt(report["vram_total_mib"], 0) + " |",
            "| Peak GPU temp (C) | " + _fmt(report["peak_gpu_temp_c"], 0) + " |",
            "| Thermal threshold (C) | " + str(report["threshold"]) + " |",
            "",
        ]
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default=DEFAULT_URL)
    parser.add_argument("--model")
    parser.add_argument("--prompt", default=DEFAULT_PROMPT)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--threshold", type=int, default=79, choices=[78, 79, 80])
    parser.add_argument("--num-predict", type=int, default=128)
    parser.add_argument("--write-baseline", action="store_true")
    parser.add_argument("--baseline", type=Path, default=BASELINE)
    args = parser.parse_args(argv)
    try:
        validate_url(args.url)
        report = benchmark(
            url=args.url,
            model=args.model,
            prompt=args.prompt,
            runs=args.runs,
            threshold=args.threshold,
            num_predict=args.num_predict,
        )
    except (ValueError, BenchmarkAbort) as error:
        print("benchmark aborted: " + str(error), file=sys.stderr)
        return 2
    except (OSError, RuntimeError) as error:
        print("benchmark failed: " + str(error), file=sys.stderr)
        return 3
    text = format_baseline(report)
    print(text)
    if args.write_baseline:
        args.baseline.write_text(text, encoding="utf-8", newline="\n")
        print("wrote " + str(args.baseline))
    return 0


if __name__ == "__main__":
    sys.exit(main())
