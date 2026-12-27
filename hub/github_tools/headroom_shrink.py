"""Shrink long tool/research text before it reaches a model prompt.

Tries ``headroom.densify`` (lossless, deterministic — real shrinkage only on
content it recognizes, e.g. JSON arrays; plain log text passes through
unchanged). When that does not actually shrink the text, falls back to
``headroom.compress`` on a tool-role message (its CCR removal regime, which
can drop lines) and restores every error/critical/... marker line the
compressed output dropped, so a "CRITICAL disk full" line never silently
disappears — restoring all of them (not a capped subset) relies on the
existing "only keep the shrunk candidate if it is actually smaller" check
below to fall back further (and ultimately to the original text unchanged)
if restoring everything leaves no real shrinkage. Token counts are a stable
length-based estimate only: Headroom's own tiktoken-backed counter can
attempt a network download of BPE vocabulary on a cold cache
(``headroom.tokenizers.tiktoken_counter``, bounded by a timeout but not
disabled by ``HEADROOM_OFFLINE``), which this module never risks — Jarvis
makes no runtime network calls except to 127.0.0.1. Off switch
``JARVIS_HEADROOM=0``. Any failure to import or run Headroom returns the
original text unchanged — callers never need their own fallback.
"""

import os
import re

_OFF_VALUES = {"0", "false", "no", "off"}
_MARKER_RE = re.compile(
    r"\b(error|critical|fatal|fail|failed|failure|exception|traceback|panic|warn|warning)\b",
    re.IGNORECASE,
)
_TOKENIZER_MODEL = (
    "jarvis-offline-estimate"  # Unknown model selects Headroom's estimator.
)


def _env_off(name):
    return os.environ.get(name, "").strip().lower() in _OFF_VALUES


def enabled():
    return not _env_off("JARVIS_HEADROOM")


def _harden_environment():
    # Defense in depth: headroom.compress() itself makes no network calls
    # and no telemetry call by default (see SECURITY_REVIEW.md), but these
    # are set before import in case a future Headroom version changes that.
    # Forced, never setdefault: an inherited HEADROOM_OFFLINE=0/
    # DO_NOT_TRACK=0/HEADROOM_BEACON=on from the parent process's
    # environment must not be able to defeat Jarvis's own offline/no-
    # telemetry policy for this module.
    os.environ["HEADROOM_OFFLINE"] = "1"
    os.environ["DO_NOT_TRACK"] = "1"
    os.environ["HEADROOM_BEACON"] = "off"


_headroom_module = None
_import_failed = False


def _load_headroom():
    global _headroom_module, _import_failed
    if _headroom_module is not None:
        return _headroom_module
    if _import_failed:
        return None
    _harden_environment()
    try:
        import headroom
    except Exception:
        _import_failed = True
        return None
    _headroom_module = headroom
    return headroom


def available():
    return enabled() and _load_headroom() is not None


def _count_tokens(text):
    """Stable length-based token estimate. Never raises.

    Deliberately not Headroom's own tiktoken-backed counter
    (``headroom.tokenizers.get_tokenizer``): on a cold cache it calls
    ``tiktoken.get_encoding()``, which downloads BPE vocabulary over the
    network. Headroom bounds that load with a timeout and falls back to
    estimation if it doesn't finish in time, but it does not skip the
    attempt under ``HEADROOM_OFFLINE`` — so using it here could still make
    a real network call, which this module (and Jarvis generally) never
    does except to 127.0.0.1. The estimate only needs to be consistent
    before/after shrinking, which a fixed chars-per-token ratio is."""
    return max(1, len(text) // 4)


def _marker_lines(text):
    return [line for line in text.splitlines() if line and _MARKER_RE.search(line)]


def _restore_missing_markers(original_text, candidate_text):
    """Append every error/critical/... marker line from ``original_text``
    that is missing from ``candidate_text`` — all of them, uncapped, so a
    critical line is never silently dropped. If restoring all of them means
    there is no real shrinkage left, ``shrink_text``'s own
    ``tokens_after < tokens_before`` check already falls back further (and
    ultimately to the original text unchanged) rather than returning a
    half-shrunk result that still lost something."""
    missing = [
        line for line in _marker_lines(original_text) if line not in candidate_text
    ]
    if not missing:
        return candidate_text
    header = f"[preserved marker lines: {len(missing)}]"
    return candidate_text + "\n\n" + header + "\n" + "\n".join(missing)


def _densify(headroom, text):
    try:
        result = headroom.densify(
            [{"role": "user", "content": text}], model=_TOKENIZER_MODEL
        )
        shrunk = result.messages[0]["content"]
    except Exception:
        return None
    return shrunk if isinstance(shrunk, str) and shrunk else None


def _compress_tool_output(headroom, text):
    try:
        result = headroom.compress(
            [{"role": "tool", "tool_call_id": "github_tools_shrink", "content": text}],
            model=_TOKENIZER_MODEL,
            kompress_model="disabled",
        )
        compressed = result.messages[0]["content"]
    except Exception:
        return None
    return compressed if isinstance(compressed, str) and compressed else None


def shrink_text(text, *, min_chars=400):
    """Return (possibly shrunk text, info dict). Never raises."""
    if not isinstance(text, str) or len(text) < min_chars:
        return text, {"used": False, "reason": "below_min_chars"}
    if not enabled():
        return text, {"used": False, "reason": "disabled"}
    headroom = _load_headroom()
    if headroom is None:
        return text, {"used": False, "reason": "headroom_unavailable"}

    tokens_before = _count_tokens(text)

    densified = _densify(headroom, text)
    if densified is not None:
        candidate = _restore_missing_markers(text, densified)
        tokens_after = _count_tokens(candidate)
        if tokens_after < tokens_before:
            return candidate, {
                "used": True,
                "tokens_before": tokens_before,
                "tokens_after": tokens_after,
                "lossless": candidate == densified,
            }

    compressed = _compress_tool_output(headroom, text)
    if compressed is not None:
        candidate = _restore_missing_markers(text, compressed)
        tokens_after = _count_tokens(candidate)
        if tokens_after < tokens_before:
            return candidate, {
                "used": True,
                "tokens_before": tokens_before,
                "tokens_after": tokens_after,
                "lossless": False,
            }

    return text, {"used": False, "reason": "no_real_shrinkage"}
