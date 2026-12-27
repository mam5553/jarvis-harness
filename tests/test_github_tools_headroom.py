"""Real-tool test for the Headroom text-shrinking wrapper."""

import importlib
import os
import sys

import pytest

from hub.github_tools import headroom_shrink


def test_shrink_text_below_minimum_is_unchanged():
    text, info = headroom_shrink.shrink_text("short", min_chars=400)
    assert text == "short"
    assert info == {"used": False, "reason": "below_min_chars"}


def test_shrink_text_disabled_env_is_unchanged(monkeypatch):
    monkeypatch.setenv("JARVIS_HEADROOM", "0")
    long_text = "repeated log line\n" * 400
    text, info = headroom_shrink.shrink_text(long_text, min_chars=10)
    assert text == long_text
    assert info == {"used": False, "reason": "disabled"}
    assert headroom_shrink.available() is False


def test_shrink_text_real_headroom_shrinks_a_long_repeated_log(monkeypatch):
    monkeypatch.delenv("JARVIS_HEADROOM", raising=False)
    pytest.importorskip("headroom")
    import tiktoken

    attempted = []

    def fail_if_download_capable(*args, **kwargs):
        attempted.append(True)
        raise AssertionError("network-capable tokenizer must not be called")

    monkeypatch.setattr(tiktoken, "get_encoding", fail_if_download_capable)
    long_text = "repeated log line\n" * 400
    text, info = headroom_shrink.shrink_text(long_text, min_chars=10)
    assert info["used"] is True
    assert info["tokens_after"] < info["tokens_before"]
    # Plain repeated text is not JSON, so lossless densify cannot shrink it;
    # real shrinkage on this text comes from the lossy compress() fallback.
    assert info["lossless"] is False
    # That fallback must still carry an error/critical marker line.
    marked = (
        "repeated log line\n" * 200
        + "CRITICAL failure line\n"
        + "repeated log line\n" * 200
    )
    shrunk, marked_info = headroom_shrink.shrink_text(marked, min_chars=10)
    assert marked_info["used"] is True
    assert marked_info["tokens_after"] < marked_info["tokens_before"]
    assert "CRITICAL failure line" in shrunk
    assert not attempted


def test_shrink_text_real_headroom_shrinks_realistic_logs_and_keeps_critical_lines(
    monkeypatch,
):
    monkeypatch.delenv("JARVIS_HEADROOM", raising=False)
    pytest.importorskip("headroom")
    lines = [f"INFO request {i} completed in {i % 50}ms status=200" for i in range(400)]
    lines[200] = "CRITICAL database failure: disk full on volume D"
    long_text = "\n".join(lines) + "\n"
    text, info = headroom_shrink.shrink_text(long_text, min_chars=10)
    assert info["used"] is True
    assert info["tokens_after"] < info["tokens_before"]
    assert "CRITICAL database failure: disk full on volume D" in text


def test_restore_missing_markers_preserves_more_than_fifty_lines():
    """A capped restoration used to silently drop critical lines past the
    50th; every marker line missing from the candidate must come back."""
    original_lines = [f"CRITICAL failure {i}" for i in range(80)]
    original_text = "\n".join(original_lines)
    restored = headroom_shrink._restore_missing_markers(
        original_text, "unrelated compressed summary"
    )
    for line in original_lines:
        assert line in restored


def test_count_tokens_never_touches_headrooms_network_capable_tokenizer(
    monkeypatch,
):
    """``headroom.tokenizers`` (tiktoken-backed) can download BPE vocab on a
    cold cache; this module must only ever use the offline estimate."""
    monkeypatch.delitem(sys.modules, "headroom.tokenizers", raising=False)
    assert headroom_shrink._count_tokens("hello world") == max(
        1, len("hello world") // 4
    )
    assert "headroom.tokenizers" not in sys.modules


def test_harden_environment_forces_safe_values_over_an_inherited_env(monkeypatch):
    monkeypatch.setenv("HEADROOM_OFFLINE", "0")
    monkeypatch.setenv("DO_NOT_TRACK", "0")
    monkeypatch.setenv("HEADROOM_BEACON", "on")
    headroom_shrink._harden_environment()
    assert os.environ["HEADROOM_OFFLINE"] == "1"
    assert os.environ["DO_NOT_TRACK"] == "1"
    assert os.environ["HEADROOM_BEACON"] == "off"


def test_shrink_text_import_failure_falls_back(monkeypatch):
    monkeypatch.delenv("JARVIS_HEADROOM", raising=False)
    monkeypatch.setattr(headroom_shrink, "_load_headroom", lambda: None)
    long_text = "x" * 500
    text, info = headroom_shrink.shrink_text(long_text, min_chars=10)
    assert text == long_text
    assert info == {"used": False, "reason": "headroom_unavailable"}
    assert headroom_shrink.available() is False


def test_module_importable_standalone():
    importlib.reload(headroom_shrink)
