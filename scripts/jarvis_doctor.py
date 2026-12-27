"""Read-only local-first preflight. Does not read secret files or open a socket."""

import argparse
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from hub.providers.local_runner import clean_desk_profile  # noqa: E402
from hub.providers.node_pool import (  # noqa: E402
    PRIMARY,
    SECONDARY,
    default_local_nodes,
    local_stack_hooks,
    validate_endpoint,
)
from hub.runtime import OPTIONAL_OVERFLOW, collect_integration_state  # noqa: E402


def _binary(name):
    return {"available": shutil.which(name) is not None, "required": False}


def doctor(repo_root, config_path=None):
    repo_root = Path(repo_root)
    state = collect_integration_state(repo_root, config_path)
    python_ok = sys.version_info[:2] == (3, 12)
    nodes = default_local_nodes()
    try:
        pool_ok = (
            len(nodes) == 2
            and [node.name for node in nodes] == [PRIMARY, SECONDARY]
            and all(validate_endpoint(node.endpoint) == node.endpoint for node in nodes)
        )
    except ValueError:
        pool_ok = False
    stack = local_stack_hooks()
    checks = {
        "node": _binary("node"),
        "npm": {
            "available": bool(shutil.which("npm") or shutil.which("npm.cmd")),
            "required": False,
        },
        "docker": _binary("docker"),
        "docker_compose": _binary("docker-compose"),
        "ollama_binary": _binary("ollama"),
        "ffmpeg": stack["ffmpeg"],
        "playwright": stack["playwright"],
        "voice_local": stack["voice_local"],
        "searxng": stack["searxng"],
        "council_cli": {"codex": _binary("codex"), "grok": _binary("grok")},
    }
    bonus = {
        "required": False,
        "zero_api_keys_required": True,
        "default_state": "disabled",
        "classification": OPTIONAL_OVERFLOW,
        "providers": ["google_ai_studio", "groq", "openrouter"],
    }
    report = {
        "local_first": True,
        "zero_api_keys_required": True,
        "offline_safe": True,
        "python": {"required": "3.12", "ok": python_ok},
        "integration": state,
        "ollama_pool": {
            "ok": pool_ok,
            "required": True,
            "nodes": [node.name for node in nodes],
            "endpoints": [node.endpoint for node in nodes] if pool_ok else [],
        },
        "checks": checks,
        "optional_bonus_overflow": bonus,
    }
    desk = clean_desk_profile()
    env = desk["recommended_env"]
    report["vram_safety_profile"] = {
        "clean_desk_profile": desk,
        "max_loaded_models": int(env["OLLAMA_MAX_LOADED_MODELS"]),
        "num_parallel": int(env["OLLAMA_NUM_PARALLEL"]),
        "flash_attention": int(env["OLLAMA_FLASH_ATTENTION"]),
        "kv_cache_type": env["OLLAMA_KV_CACHE_TYPE"],
        "keep_alive": env["OLLAMA_KEEP_ALIVE"],
        "default_num_ctx": desk["default_num_ctx"],
        "throttle_temp_c": desk["throttle_temp_c"],
        "hard_stop_temp_c": desk["hard_stop_temp_c"],
        "vram_ceiling_mib": desk["gpu_vram_mib"],
    }
    report["lite_mode_supported"] = True
    report["ready_local_first"] = bool(
        python_ok
        and state["all_disabled"]
        and pool_ok
        and report["zero_api_keys_required"]
        and bonus["required"] is False
        and bonus["zero_api_keys_required"] is True
        and bonus["default_state"] == "disabled"
    )
    return report


def render_text(report):
    bonus = report["optional_bonus_overflow"]
    lines = [
        "Jarvis doctor",
        "architecture: local-first open-source",
        "zero_api_keys_required: "
        + ("true" if report["zero_api_keys_required"] else "false"),
        "ready_local_first: " + ("true" if report["ready_local_first"] else "false"),
        "offline_safe: " + ("true" if report["offline_safe"] else "false"),
        "python_3_12: " + ("ok" if report["python"]["ok"] else "missing"),
        "integration_slots: "
        + ("disabled" if report["integration"]["all_disabled"] else "review"),
        "ollama_pool: " + ("ok" if report["ollama_pool"]["ok"] else "unavailable"),
        "classification: " + bonus["classification"],
    ]
    for name in report["ollama_pool"]["nodes"]:
        if isinstance(name, str) and name.replace("-", "").isalnum():
            lines.append("node: " + name)
    for endpoint in report["ollama_pool"]["endpoints"]:
        if isinstance(endpoint, str) and endpoint.startswith("http://127.0.0.1:"):
            lines.append("endpoint: " + endpoint)
    for kind in ("slots", "providers"):
        for name, value in report["integration"][kind].items():
            if (
                value in {"disabled", "enabled", "other"}
                and name.replace("_", "").isalnum()
            ):
                lines.append(f"{kind} {name}: {value}")
    for name, check in report["checks"].items():
        if name == "voice_local":
            for engine in ("whisper", "kokoro", "piper"):
                state = "present" if check[engine] else "absent"
                lines.append(f"voice_local {engine}: {state} required=false")
        elif name == "searxng":
            lines.append(
                "searxng: disabled required=false endpoint=http://127.0.0.1:8080"
            )
        elif name == "council_cli":
            for tool, item in check.items():
                state = "present" if item["available"] else "absent"
                lines.append(f"council {tool}: {state} required=false")
        else:
            state = "present" if check["available"] else "absent"
            lines.append(f"{name}: {state} required=false")
    lines.append(
        "optional_bonus_overflow: required="
        + ("true" if bonus["required"] else "false")
        + " zero_api_keys_required="
        + ("true" if bonus["zero_api_keys_required"] else "false")
        + " default_state="
        + bonus["default_state"]
    )
    lines.append("providers: google_ai_studio groq openrouter optional")
    safety = report["vram_safety_profile"]
    lines.append(
        "vram_safety_profile: "
        + "ceiling_mib="
        + str(safety["vram_ceiling_mib"])
        + " throttle_temp_c="
        + str(safety["throttle_temp_c"])
        + " hard_stop_temp_c="
        + str(safety["hard_stop_temp_c"])
        + " max_loaded_models="
        + str(safety["max_loaded_models"])
        + " num_parallel="
        + str(safety["num_parallel"])
        + " flash_attention="
        + str(safety["flash_attention"])
        + " kv_cache_type="
        + safety["kv_cache_type"]
        + " keep_alive="
        + safety["keep_alive"]
        + " default_num_ctx="
        + str(safety["default_num_ctx"])
    )
    lines.append(
        "lite_mode_supported: " + ("true" if report["lite_mode_supported"] else "false")
    )
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="jarvis_doctor")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--config", type=Path)
    args = parser.parse_args(argv)
    report = doctor(ROOT, config_path=args.config)
    if args.json:
        import json

        print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    else:
        print(render_text(report))
    return 0 if report["ready_local_first"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
