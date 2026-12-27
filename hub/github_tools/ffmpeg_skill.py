"""Video editing operations for the clipping pipeline via the vendored
ffmpeg-skill scripts, using the repo's own ffmpeg/ffprobe build.

The vendored scripts are resolved in this order so the feature keeps working
whichever checkout it runs from (this worktree, the merged main checkout, or
any other clone): an explicit env override
(``JARVIS_FFMPEG_SKILL_SCRIPTS``), then a tools folder inside the repo
(``<repo>/tools/github_tools/ffmpeg-skill/scripts``, never committed — see
``.gitignore``), then the one stable absolute location the pinned,
hash-verified copy lives at outside any checkout, else unavailable.

Every output path is checked, before any subprocess runs, to resolve inside
the caller's staging root. Off switch ``JARVIS_FFMPEG_SKILL=0``. Missing
scripts or missing ffmpeg leaves the clipping pipeline
(``hub/media/wave1_executor.py``'s opt-in ``--ffmpeg-skill-loudness`` hook)
unaffected: every function here returns ``{"ok": False, "reason": ...}``
instead of raising, and that hook is a no-op whenever ``available()`` is
``False``.
"""

import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import sys

_OFF_VALUES = {"0", "false", "no", "off"}
_REPO_ROOT = Path(__file__).resolve().parents[2]
_REPO_TOOLS_SCRIPTS = _REPO_ROOT / "tools" / "github_tools" / "ffmpeg-skill" / "scripts"
_VENDOR_ENV = "JARVIS_FFMPEG_SKILL_VENDOR"
_FFMPEG_BIN_ENV = "JARVIS_FFMPEG_BIN"
# Minimal environment passed to vendored scripts: never the full parent
# os.environ, so API keys and tokens in the parent process are not leaked.
_ENV_ALLOWLIST = frozenset(
    {
        "PATH",
        "PATHEXT",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "HOME",
        "HOMEDRIVE",
        "HOMEPATH",
        "APPDATA",
        "LOCALAPPDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "PROGRAMDATA",
        "LANG",
        "LC_ALL",
        "SYSTEMDRIVE",
        "NUMBER_OF_PROCESSORS",
    }
)


def _vendor_scripts():
    override = os.environ.get(_VENDOR_ENV, "").strip()
    return Path(override) if override else None


def _known_ffmpeg_bin():
    override = os.environ.get(_FFMPEG_BIN_ENV, "").strip()
    return Path(override) if override else None


_SCRIPT_TIMEOUT = 300


def _env_off(name):
    return os.environ.get(name, "").strip().lower() in _OFF_VALUES


def enabled():
    return not _env_off("JARVIS_FFMPEG_SKILL")


def resolve_scripts_dir():
    override = os.environ.get("JARVIS_FFMPEG_SKILL_SCRIPTS", "").strip()
    if override:
        candidate = Path(override)
        return candidate if (candidate / "probe.py").is_file() else None
    vendor = _vendor_scripts()
    candidates = (
        (_REPO_TOOLS_SCRIPTS,) if vendor is None else (_REPO_TOOLS_SCRIPTS, vendor)
    )
    for candidate in candidates:
        if (candidate / "probe.py").is_file():
            return candidate
    return None


def _path_with_known_ffmpeg():
    path = os.environ.get("PATH", "")
    known = _known_ffmpeg_bin()
    if known is not None and known.is_dir():
        path = str(known) + os.pathsep + path
    return path


def ffmpeg_on_path():
    return shutil.which("ffmpeg", path=_path_with_known_ffmpeg()) is not None


def available():
    return enabled() and resolve_scripts_dir() is not None and ffmpeg_on_path()


def _jailed(staging_root, path):
    resolved = Path(path).resolve()
    root = Path(staging_root).resolve()
    if not resolved.is_relative_to(root):
        raise ValueError("output path outside staging root")
    return resolved


def _run_script(name, args, *, staging_root, timeout=_SCRIPT_TIMEOUT):
    scripts_dir = resolve_scripts_dir()
    if not enabled() or scripts_dir is None or not ffmpeg_on_path():
        return {"ok": False, "reason": "ffmpeg_skill_unavailable"}
    env = {k: v for k, v in os.environ.items() if k.upper() in _ENV_ALLOWLIST}
    env["PATH"] = _path_with_known_ffmpeg()
    env["FFMPEG_SKILL_USAGE_LOG"] = "0"
    env["FFMPEG_SKILL_ROOTS"] = str(Path(staging_root).resolve())
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        result = subprocess.run(
            [sys.executable, str(scripts_dir / name), *args, "--json"],
            cwd=str(scripts_dir),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            shell=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "reason": f"ffmpeg_skill_error:{type(exc).__name__}"}
    try:
        payload = json.loads(result.stdout)
    except ValueError:
        return {
            "ok": False,
            "reason": "unparsable_json",
            "returncode": result.returncode,
            "stderr": (result.stderr or "")[:500],
        }
    ok = result.returncode == 0 and (
        payload.get("status") != "failed" if isinstance(payload, dict) else True
    )
    return {"ok": ok, "result": payload}


def _input_ok(path, staging_root):
    """Reject flag-like names and inputs outside the staging root."""
    raw = str(path)
    if raw.startswith("-") or Path(raw).name.startswith("-"):
        return None
    resolved = Path(path).resolve()
    if staging_root is not None:
        root = Path(staging_root).resolve()
        if not resolved.is_relative_to(root):
            return None
    return resolved


def probe(path, *, staging_root=None):
    path = _input_ok(path, staging_root)
    if path is None:
        return {"ok": False, "reason": "input path rejected"}
    return _run_script(
        "probe.py", [str(path)], staging_root=staging_root or path.parent, timeout=120
    )


def _finite_number(value):
    if type(value) not in (int, float):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def cut(src, dst, *, start, end=None, duration=None, staging_root, accurate=False):
    if not _finite_number(start):
        return {"ok": False, "reason": "start must be a finite number"}
    for name, value in (("end", end), ("duration", duration)):
        if value is not None and not _finite_number(value):
            return {"ok": False, "reason": f"{name} must be a finite number"}
    try:
        dst_path = _jailed(staging_root, dst)
    except ValueError as exc:
        return {"ok": False, "reason": str(exc)}
    src_path = _input_ok(src, staging_root)
    if src_path is None:
        return {"ok": False, "reason": "input path rejected"}
    args = [str(src_path), "--start", str(start)]
    if end is not None:
        args += ["--end", str(end)]
    elif duration is not None:
        args += ["--duration", str(duration)]
    args += ["-o", str(dst_path), "--overwrite"]
    if accurate:
        args.append("--accurate")
    return _run_script("cut.py", args, staging_root=staging_root)


def normalize_loudness(src, dst, *, staging_root, target_lufs=-14.0, true_peak=-1.0):
    for name, value in (("target_lufs", target_lufs), ("true_peak", true_peak)):
        if not _finite_number(value):
            return {"ok": False, "reason": f"{name} must be a finite number"}
    try:
        dst_path = _jailed(staging_root, dst)
    except ValueError as exc:
        return {"ok": False, "reason": str(exc)}
    src_path = _input_ok(src, staging_root)
    if src_path is None:
        return {"ok": False, "reason": "input path rejected"}
    args = [
        str(src_path),
        "-I",
        str(target_lufs),
        "--tp",
        str(true_peak),
        "-o",
        str(dst_path),
        "--overwrite",
    ]
    return _run_script("loudness.py", args, staging_root=staging_root)


def check_platform(path, *, platform="shorts", staging_root=None):
    path = _input_ok(path, staging_root)
    if path is None:
        return {"ok": False, "reason": "input path rejected"}
    if not isinstance(platform, str) or platform.startswith("-"):
        return {"ok": False, "reason": "platform rejected"}
    return _run_script(
        "check.py",
        [str(path), "--platform", platform],
        staging_root=staging_root or path.parent,
        timeout=180,
    )
