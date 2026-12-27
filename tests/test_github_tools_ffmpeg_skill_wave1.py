"""Real-tool test for the opt-in ffmpeg-skill loudness hook on the
Wave 1 clipping pipeline.

Off by default: the existing render path must be exercised with the hook
never touched. On: a real, deliberately quiet clip must measure closer to
the loudness target after the hook runs.
"""

import json
import re
import shutil
import subprocess

import pytest

from hub.github_tools import ffmpeg_skill
from hub.media import Wave1ClipExecutor
from hub.providers.local_runner import HardwareTelemetry


def cool():
    return HardwareTelemetry(40, 100, 6144, 30)


def job(source, **options):
    return {
        "id": 1,
        "name": "wave1_clip",
        "weight": "heavy",
        "payload": {"workflow": "wave1_clip", "input_video": str(source), **options},
    }


def _synthesize_quiet(path):
    subprocess.run(
        [
            "ffmpeg",
            "-y",
            "-f",
            "lavfi",
            "-i",
            "testsrc=duration=3:size=640x360:rate=15",
            "-f",
            "lavfi",
            "-i",
            "sine=frequency=440:duration=3,volume=0.03",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            "-c:a",
            "aac",
            str(path),
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=120,
    )


def _measure_lufs(path):
    result = subprocess.run(
        [
            "ffmpeg",
            "-hide_banner",
            "-nostdin",
            "-i",
            str(path),
            "-af",
            "loudnorm=I=-14:TP=-1:LRA=11:print_format=json",
            "-f",
            "null",
            "-",
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    match = re.search(r"\{[^{}]*\"input_i\"[^{}]*\}", result.stderr, re.S)
    assert match, result.stderr
    return float(json.loads(match.group(0))["input_i"])


def _real_ffmpeg_available():
    return shutil.which("ffmpeg") is not None and shutil.which("ffprobe") is not None


def test_flag_off_or_omitted_never_calls_ffmpeg_skill(tmp_path, monkeypatch):
    if not _real_ffmpeg_available():
        pytest.skip("real ffmpeg/ffprobe genuinely unavailable on this machine")

    def boom(*args, **kwargs):
        raise AssertionError("ffmpeg_skill.normalize_loudness must not run while off")

    monkeypatch.setattr(ffmpeg_skill, "normalize_loudness", boom)
    source = tmp_path / "input.mp4"
    _synthesize_quiet(source)

    omitted = Wave1ClipExecutor(
        tmp_path / "stage-omitted", safety_probe=cool, allowed_input_roots=[tmp_path]
    )
    result_omitted = omitted(job(source))
    assert result_omitted["clip_count"] == 1

    explicit_off = Wave1ClipExecutor(
        tmp_path / "stage-explicit-off",
        safety_probe=cool,
        ffmpeg_skill_loudness=False,
        allowed_input_roots=[tmp_path],
    )
    result_explicit = explicit_off(job(source))
    assert result_explicit["clip_count"] == 1


def test_flag_on_normalizes_measured_loudness_of_staged_clip(tmp_path):
    if not ffmpeg_skill.available():
        pytest.skip(
            "ffmpeg-skill scripts or ffmpeg genuinely unavailable on this machine"
        )
    source = tmp_path / "input.mp4"
    _synthesize_quiet(source)

    baseline = Wave1ClipExecutor(
        tmp_path / "stage-baseline", safety_probe=cool, allowed_input_roots=[tmp_path]
    )
    baseline_result = baseline(job(source))
    baseline_clip = tmp_path / "stage-baseline" / "clip-1" / "clip_1.mp4"
    assert baseline_clip.is_file()

    processed = Wave1ClipExecutor(
        tmp_path / "stage-processed",
        safety_probe=cool,
        ffmpeg_skill_loudness=True,
        allowed_input_roots=[tmp_path],
    )
    processed_result = processed(job(source))
    processed_clip = tmp_path / "stage-processed" / "clip-1" / "clip_1.mp4"
    assert processed_clip.is_file()

    assert baseline_result["clip_count"] == processed_result["clip_count"] == 1

    baseline_lufs = _measure_lufs(baseline_clip)
    processed_lufs = _measure_lufs(processed_clip)
    assert abs(processed_lufs - (-14.0)) < abs(baseline_lufs - (-14.0))
    assert processed_clip.read_bytes() != baseline_clip.read_bytes()
