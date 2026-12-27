"""Build a sanitized public showcase outside the repository."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from hub.runtime import OPTIONAL_OVERFLOW, stage_report  # noqa: E402
from scripts.verify_git_contents import ALLOWED  # noqa: E402


class LeakDetectedError(RuntimeError):
    def __init__(self, category):
        self.category = category
        super().__init__("leak detected: " + category)


_PATTERNS = (
    (
        "private-key",
        re.compile("-----BEGIN " + "(?:(?:RSA|OPENSSH|EC) )?PRIVATE KEY-----"),
    ),
    (
        "api-key",
        re.compile("(?:sk-|ghp_|AKIA|AIza|gsk_)" + "[A-Za-z0-9_-]{18,}"),
    ),
    ("jwt", re.compile("eyJ" + r"[\w-]{4,}\.[\w-]{4,}\.[\w-]{4,}")),
    (
        "credential-assignment",
        re.compile(
            r"(?i:(?:password|api[-_]?key|access[-_]?token|refresh[-_]?token|client[-_]?secret|private[-_]?code))"
            r"""['"]?\s*[:=]\s*(?!\s)(?!(?i:null|redacted|'redacted'|"redacted"|\(redacted\)|'\(redacted\)'|"\(redacted\)")(?=$|[\s;,}\]]))"""
            r"""(?:['"][^'"]+|[^\s'";,}\]]+)"""
        ),
    ),
    (
        "credential-assignment",
        re.compile(
            r"""(?i:\bauthorization['"]?\s*[:=]\s*['"]?bearer[ \t]+)"""
            r"""(?![ \t])(?!(?i:redacted|\(redacted\))(?=$|[\s'";,}\]]))"""
            r"""[^\s'";,}\]]+"""
        ),
    ),
    ("email", re.compile(r"[\w.+%-]+@[\w.-]+\.[A-Za-z]{2,}")),
    ("evm", re.compile(r"\b0x[a-fA-F0-9]{40}\b")),
    ("solana", re.compile(r"\b[1-9A-HJ-NP-Za-km-z]{43,44}\b")),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    (
        "phone",
        re.compile(
            r"(?:\b\d{3}[-. ]?|\(\d{3}\)\s*)\d{3}[-. ]?\d{4}\b"
            r"|(?<!\w)\+[1-9](?:[ .-]?\d){6,14}\b"
            r"|(?<![\w+])[1-9](?:[ .-]?\d){9,14}\b"
        ),
    ),
    (
        "tier1-marker",
        re.compile(
            "tier1_" + "private" + "|body_enc|" + "vault:" + "|tier1_" + "record"
        ),
    ),
    (
        "windows-user-path",
        re.compile(r"[A-Za-z]:\\{1,2}Users\\{1,2}|[A-Za-z]:/Users/", re.IGNORECASE),
    ),
    ("unix-home-path", re.compile(r"(?:/home/|/Users/)[^/\s\"']+|/root/[^/\s\"']+")),
    (
        "financial-amount",
        re.compile(
            r"[$€]\s*[+-]?(?:\d|[.,]\d)|\b(?:USD|EUR)\s*[+-]?(?:\d|[.,]\d)|\b\d(?:[\d,.]*\d)?\s*(?:USD\b|EUR\b|€)|\b(?:total|amount|net|debt|reserve|upgrade|threshold|revenue|balance|refund)_cents[\"']?\s*[:=]\s*[\"']?[+-]?\d",
            re.IGNORECASE,
        ),
    ),
)
_SAFE_REL = re.compile(r"[A-Za-z0-9_./-]{1,160}")


def scan_for_leaks(output_dir):
    root = Path(output_dir)
    for path in sorted(item for item in root.rglob("*") if item.is_file()):
        text = path.read_bytes().decode("utf-8", errors="replace")
        for category, pattern in _PATTERNS:
            if pattern.search(text):
                raise LeakDetectedError(category)


def _json(data):
    return json.dumps(data, indent=2, sort_keys=True) + "\n"


def _write(path, text):
    path.write_text(text, encoding="utf-8", newline="\n")


def _allowlisted():
    names = []
    for name in sorted(ALLOWED):
        if _SAFE_REL.fullmatch(name) and ".." not in name.split("/"):
            names.append(name)
    return names


def _eval_modules(repo):
    found = []
    root = Path(repo) / "evals" / "security"
    if not root.is_dir():
        return found
    for path in sorted(root.glob("*.py")):
        rel = path.relative_to(repo).as_posix()
        if _SAFE_REL.fullmatch(rel):
            found.append(rel)
    return found


def _readme():
    return """# Jarvis

Jarvis is a local-first, open-source operational assistant. It boots, passes preflight, and runs core workflows with zero required API keys. Local weights and tools stay on disk, so a vendor cannot revoke, leak, or reprice the backbone.

## Local backbone

The primary model path is a two-node Ollama pool on private loopback, LAN, or Tailscale addresses. The primary node is a unified-memory host for heavy 30B mixture-of-experts and long context. The secondary node is a CUDA host for background work and 7B to 14B models.

Subscription CLI doors such as Codex CLI and Grok Build CLI are detected locally. The doctor checks that the commands exist and does not read credentials.

Open-source local tools complete the stack: FFmpeg, Playwright, Whisper, Kokoro, Piper, and a SearXNG metasearch hook. SearXNG stays disabled until an operator points it at loopback or a private LAN address.

## Optional overflow

Google AI Studio, Groq, and OpenRouter are optional / zero-keys-required bonus overflow. They are disabled by default. Startup, health, doctor, and core workflows do not need them. Only public work may use an explicitly enabled overflow router. Private and operational work stays on the local pool.

## Security model

Integration slots are default-deny and remain disabled until a later explicit authorization. The runtime listens only on 127.0.0.1, checks the Host header, and requires owner basic auth. Local control actions also require a CSRF token. Tier 1 vault contents are never copied into status output or this showcase. Desktop control is off by default. The owner kill path disables it and revokes active sessions.
"""


def _architecture():
    return """# Architecture summary

## Three-tier isolation

Tier 1 is the local vault for sensitive personal records. It is not sent to model providers, status pages, or this showcase. Tier 2 is operational data for trusted local workflows. Tier 3 is public material. Public work can be screened. Private and operational work cannot fall through to an external model.

## Default-deny firewall

Every integration slot starts disabled. The firewall screens untrusted content and does not grant authority. Slots stay disabled in the checked-in configuration. A missing policy, a killed desktop latch, or a failed check stops the action.

## Local Ollama pool and open-source tools

Local open-source weights are the backbone. The pool prefers the primary node for heavy and 30B mixture-of-experts models, and the secondary CUDA node for background and smaller models. Each endpoint must be loopback, a private LAN address, or a Tailscale address. Public URLs and embedded credentials are rejected.

FFmpeg, Playwright, Whisper, Kokoro, Piper, and SearXNG are local capability hooks. They are not hosted API keys. SearXNG is disabled by default.

## Optional Tier 3 overflow

External free-tier model APIs are optional / zero-keys-required and disabled by default. They are bonus capacity for public prompts only, and they are never required for a doctor pass or a healthy runtime. The local pool does not route to a denied external model family.
"""


def build_showcase(repo_root, output_dir):
    repo = Path(repo_root).resolve()
    requested = Path(output_dir)
    if requested.is_symlink() or requested.exists():
        raise ValueError("showcase output must be a new directory")
    output = requested.resolve()
    if output == repo or repo in output.parents:
        raise ValueError("showcase output must be outside the repository")
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".showcase-", dir=output.parent) as temporary:
        staging = Path(temporary) / "bundle"
        staging.mkdir()
        manifest = _build_bundle(repo, staging)
        if output.exists() or output.is_symlink():
            raise ValueError("showcase output must be a new directory")
        staging.rename(output)
    return manifest


def _build_bundle(repo, output):
    stages = stage_report(repo)
    ledger = {
        "local_first": True,
        "open_source": True,
        "zero_api_keys_required": True,
        "external_integration_slots": (
            "disabled" if stages["external_slots_disabled"] else "review"
        ),
        "stages": stages["stages"],
        "allowlisted_modules": _allowlisted(),
    }
    security = {
        "local_first": True,
        "zero_api_keys_required": True,
        "default_deny": True,
        "loopback_only_runtime": True,
        "private_tiers_stay_local": True,
        "optional_overflow": OPTIONAL_OVERFLOW,
        "invariants": [
            "Integration slots stay disabled until a later explicit authorization.",
            "The runtime binds only to IPv4 loopback and requires the owner.",
            "Tier 1 vault contents are not copied into status or public showcase files.",
            "Private and operational work does not use external overflow.",
            "Desktop control defaults off. The owner kill path revokes active sessions.",
            "Public showcase output is rejected if credentials or personal identifiers appear.",
            "External free-tier model APIs are optional / zero-keys-required and disabled by default.",
        ],
        "eval_modules": _eval_modules(repo),
        "source_gate": "scripts/verify_git_contents.py",
    }
    files = {
        "README.md": _readme(),
        "ARCHITECTURE_SUMMARY.md": _architecture(),
        "STAGE_LEDGER.json": _json(ledger),
        "SECURITY_EVAL_SUMMARY.json": _json(security),
    }
    for name, text in files.items():
        _write(output / name, text)
    manifest = {
        "algorithm": "sha256",
        "local_first": True,
        "zero_api_keys_required": True,
        "files": [
            {
                "path": name,
                "sha256": hashlib.sha256((output / name).read_bytes()).hexdigest(),
            }
            for name in sorted(files)
        ],
    }
    _write(output / "MANIFEST.json", _json(manifest))
    scan_for_leaks(output)
    return manifest


def main(argv=None):
    parser = argparse.ArgumentParser(prog="build_showcase")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        build_showcase(ROOT, args.output)
    except (ValueError, LeakDetectedError) as exc:
        print(type(exc).__name__, file=sys.stderr)
        return 1
    print("showcase ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
