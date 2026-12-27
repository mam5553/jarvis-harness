"""Real-tool test for the ffmpeg-skill wrapper."""

import subprocess

import pytest

from hub.github_tools import ffmpeg_skill


def _synthesize(path):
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
            "sine=frequency=440:duration=3",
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


def test_disabled_never_spawns_a_subprocess(monkeypatch, tmp_path):
    monkeypatch.setenv("JARVIS_FFMPEG_SKILL", "0")

    def boom(*args, **kwargs):
        raise AssertionError("subprocess must not be spawned while disabled")

    monkeypatch.setattr(subprocess, "run", boom)
    assert ffmpeg_skill.probe(tmp_path / "nothing.mp4") == {
        "ok": False,
        "reason": "ffmpeg_skill_unavailable",
    }
    assert ffmpeg_skill.available() is False


def test_missing_scripts_never_spawns_a_subprocess(monkeypatch, tmp_path):
    monkeypatch.delenv("JARVIS_FFMPEG_SKILL", raising=False)
    monkeypatch.setenv("JARVIS_FFMPEG_SKILL_SCRIPTS", str(tmp_path / "no-such-scripts"))

    def boom(*args, **kwargs):
        raise AssertionError("subprocess must not be spawned with no scripts dir")

    monkeypatch.setattr(subprocess, "run", boom)
    assert ffmpeg_skill.resolve_scripts_dir() is None
    assert ffmpeg_skill.available() is False
    assert ffmpeg_skill.probe(tmp_path / "nothing.mp4")["ok"] is False


def test_output_outside_staging_root_is_refused_before_any_subprocess(
    monkeypatch, tmp_path
):
    monkeypatch.delenv("JARVIS_FFMPEG_SKILL", raising=False)

    def boom(*args, **kwargs):
        raise AssertionError("subprocess must not be spawned for a jail violation")

    monkeypatch.setattr(subprocess, "run", boom)
    staging = tmp_path / "staging"
    staging.mkdir()
    outside = tmp_path / "outside.mp4"
    result = ffmpeg_skill.cut(
        tmp_path / "in.mp4", outside, start=0, end=1, staging_root=staging
    )
    assert result == {"ok": False, "reason": "output path outside staging root"}


@pytest.mark.parametrize(
    "value", ["1", True, False, float("nan"), float("inf"), -float("inf")]
)
@pytest.mark.parametrize(
    "field", ["start", "end", "duration", "target_lufs", "true_peak"]
)
def test_rejects_invalid_numeric_arguments(monkeypatch, tmp_path, field, value):
    def boom(*args, **kwargs):
        pytest.fail("invalid numeric argument reached script runner")

    monkeypatch.setattr(ffmpeg_skill, "_run_script", boom)
    if field in ("start", "end", "duration"):
        call = ffmpeg_skill.cut
        options = {"start": 0, "end": 1}
    else:
        call = ffmpeg_skill.normalize_loudness
        options = {}
    options[field] = value
    result = call(
        tmp_path / "in.mp4", tmp_path / "out.mp4", staging_root=tmp_path, **options
    )
    assert result == {"ok": False, "reason": f"{field} must be a finite number"}


@pytest.mark.parametrize("field", ["start", "target_lufs", "true_peak"])
def test_required_numeric_arguments_reject_none(monkeypatch, tmp_path, field):
    def boom(*args, **kwargs):
        pytest.fail("None reached script runner")

    monkeypatch.setattr(ffmpeg_skill, "_run_script", boom)
    call = ffmpeg_skill.cut if field == "start" else ffmpeg_skill.normalize_loudness
    result = call(
        tmp_path / "in.mp4",
        tmp_path / "out.mp4",
        staging_root=tmp_path,
        **{field: None},
    )
    assert result == {"ok": False, "reason": f"{field} must be a finite number"}


def test_valid_numeric_arguments_reach_script_runner(monkeypatch, tmp_path):
    calls = []

    def run(script, args, **kwargs):
        calls.append((script, args))
        return {"ok": True}

    monkeypatch.setattr(ffmpeg_skill, "_run_script", run)
    src, dst = tmp_path / "in.mp4", tmp_path / "out.mp4"
    assert ffmpeg_skill.cut(src, dst, start=0, end=1.5, staging_root=tmp_path)["ok"]
    assert ffmpeg_skill.cut(src, dst, start=0.5, duration=1, staging_root=tmp_path)[
        "ok"
    ]
    assert ffmpeg_skill.normalize_loudness(
        src, dst, target_lufs=-14, true_peak=-1.5, staging_root=tmp_path
    )["ok"]
    assert calls == [
        (
            "cut.py",
            [str(src), "--start", "0", "--end", "1.5", "-o", str(dst), "--overwrite"],
        ),
        (
            "cut.py",
            [
                str(src),
                "--start",
                "0.5",
                "--duration",
                "1",
                "-o",
                str(dst),
                "--overwrite",
            ],
        ),
        (
            "loudness.py",
            [str(src), "-I", "-14", "--tp", "-1.5", "-o", str(dst), "--overwrite"],
        ),
    ]


def test_real_probe_cut_and_check(tmp_path, monkeypatch):
    if not ffmpeg_skill.available():
        pytest.skip(
            "ffmpeg-skill scripts or ffmpeg genuinely unavailable on this machine"
        )
    usage_log = tmp_path / "outside-staging-usage.jsonl"
    monkeypatch.setenv("FFMPEG_SKILL_USAGE_LOG", str(usage_log))
    source = tmp_path / "input.mp4"
    _synthesize(source)

    probed = ffmpeg_skill.probe(source)
    assert probed["ok"] is True, probed
    assert probed["result"]["video"]["width"] == 640

    staging = tmp_path / "staging"
    staging.mkdir()
    clip = staging / "clip.mp4"
    cut_result = ffmpeg_skill.cut(source, clip, start=0, end=1, staging_root=staging)
    assert cut_result["ok"] is True, cut_result
    assert clip.is_file()

    probed_clip = ffmpeg_skill.probe(clip)
    assert probed_clip["ok"] is True
    assert probed_clip["result"]["duration"] <= 1.5

    checked = ffmpeg_skill.check_platform(clip, platform="shorts")
    assert "result" in checked
    assert not usage_log.exists()
