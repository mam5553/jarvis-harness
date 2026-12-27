"""Trusted local scheduler executor for staging vertical video exports."""

import hashlib
import json
import math
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from hub.control.gate import ControlDenied
from hub.github_tools import ffmpeg_skill
from hub.providers.local_runner import (
    HardwareTelemetry,
    LocalOllamaRunner,
    RunnerSafetyError,
    SafetyDecision,
    evaluate_hardware_safety,
    probe_hardware_telemetry,
)
from .adapters import jail_path


# Windows reserved device names, enforced on every platform so a slug that is
# unsafe on Windows is rejected everywhere. pathlib's is_reserved() only
# reports these on Windows and is deprecated.
_WINDOWS_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    | {f"COM{digit}" for digit in "123456789"}
    | {f"LPT{digit}" for digit in "123456789"}
)


def _windows_reserved_name(slug: str) -> bool:
    stem = slug.split(".", 1)[0].rstrip(" ").upper()
    return stem in _WINDOWS_RESERVED_NAMES


_PLATFORMS = {"reels": "Reels", "shorts": "Shorts", "tiktok": "TikTok"}
_LOCAL_INPUT = [
    "-protocol_whitelist",
    "file",
    "-format_whitelist",
    "mov,mp4,m4a,3gp,3g2,mj2,matroska,webm,avi,mpeg,mpegts",
]


def _path(value):
    if not isinstance(value, (str, Path)) or "\0" in str(value):
        raise ControlDenied("invalid local media path")
    path = Path(value).resolve()
    if str(path).startswith(("\\\\", "//")):
        raise ControlDenied("network media paths denied")
    return path


def _seconds(value):
    if type(value) not in (int, float) or not math.isfinite(value):
        raise ControlDenied("invalid clip time")
    return float(value)


def _run(args):
    try:
        result = subprocess.run(
            args, shell=False, capture_output=True, text=True, timeout=120
        )
    except (OSError, subprocess.TimeoutExpired):
        raise RuntimeError(f"{args[0]} unavailable or timed out") from None
    if result.returncode != 0:
        raise RuntimeError(f"{args[0]} failed")
    return result.stdout


def _probe(path):
    return json.loads(
        _run(
            [
                "ffprobe",
                "-v",
                "error",
                "-print_format",
                "json",
                "-show_format",
                "-show_streams",
                *_LOCAL_INPUT,
                str(path),
            ]
        )
    )


def _video(info):
    stream = next(
        (
            s
            for s in info["streams"]
            if s["codec_type"] == "video"
            and not s.get("disposition", {}).get("attached_pic")
        ),
        None,
    )
    if stream is None:
        raise ControlDenied("video stream required")
    return stream


def _offline(brief, platform):
    topic = " ".join(brief.split()) or "this moment"
    hook = f"Take a closer look at {topic}."
    hashtags = ["#Video", "#Highlights", f"#{_PLATFORMS[platform]}"]
    return {
        "hook": hook,
        "caption": f"{hook}\n{' '.join(hashtags)}",
        "hashtags": hashtags,
    }


class Wave1ClipExecutor:
    def __init__(
        self,
        staging_root: Path,
        *,
        allowed_input_roots=None,
        gateway=None,
        safety_probe=None,
        runner=None,
        model="qwen3:4b",
        ffmpeg_skill_loudness=False,
        loudness_target_lufs=-14.0,
    ):
        self.staging_root = _path(staging_root)
        # Fail closed: without an explicit allowlist, inputs must live under
        # the staging root.
        self.allowed_input_roots = (
            (self.staging_root,)
            if allowed_input_roots is None
            else tuple(_path(root) for root in allowed_input_roots)
        )
        self.gateway = gateway
        self.runner = runner
        self.model = model
        self.safety_probe = safety_probe or (
            runner.safety_decision if runner is not None else probe_hardware_telemetry
        )
        # Opt-in only: the default path (flag off) is byte-for-byte the
        # existing render, with ffmpeg_skill never imported-and-used.
        self.ffmpeg_skill_loudness = bool(ffmpeg_skill_loudness)
        self.loudness_target_lufs = float(loudness_target_lufs)

    def _checkpoint(self):
        if self.gateway is not None:
            self.gateway.checkpoint()

    def _safe(self):
        self._checkpoint()
        try:
            sample = self.safety_probe()
            if type(sample) is HardwareTelemetry:
                sample = evaluate_hardware_safety(sample)
            if type(sample) is SafetyDecision and sample.allowed:
                sample = evaluate_hardware_safety(sample.telemetry)
            if type(sample) is not SafetyDecision or sample.action != "allow":
                raise RunnerSafetyError(reason="hardware_safety_denied")
        except Exception:
            raise RunnerSafetyError(reason="hardware_safety_denied") from None
        self._checkpoint()

    def _validate(self, job):
        payload = job["payload"]
        if (
            type(payload) is not dict
            or payload.get("workflow") != "wave1_clip"
            or job.get("weight") != "heavy"
        ):
            raise ControlDenied("invalid heavy Wave 1 job")
        if set(payload) - {
            "workflow",
            "input_video",
            "job_slug",
            "clips",
            "brief",
            "platform",
            "use_ollama",
        }:
            raise ControlDenied("unknown Wave 1 payload field")
        slug = payload.get("job_slug", f"clip-{job['id']}")
        if (
            type(slug) is not str
            or not re.fullmatch(r"[a-zA-Z0-9_-]{1,100}", slug)
            or _windows_reserved_name(slug)
        ):
            raise ControlDenied("invalid job slug")
        directory = self.staging_root / slug
        jail_path(self.staging_root, directory)
        if directory.exists() or directory.is_symlink():
            raise ControlDenied("staging directory already exists")
        source = _path(payload.get("input_video"))
        if not source.is_file() or not any(
            source.is_relative_to(root) for root in self.allowed_input_roots
        ):
            raise ControlDenied("input video outside allowed files")
        brief = payload.get("brief", "")
        platform = payload.get("platform", "shorts")
        use_ollama = payload.get("use_ollama", False)
        if (
            type(brief) is not str
            or type(platform) is not str
            or platform not in _PLATFORMS
            or type(use_ollama) is not bool
        ):
            raise ControlDenied("invalid caption options")
        clips = payload.get("clips", [{"start_seconds": 0.0, "duration_seconds": 3.0}])
        if type(clips) is not list or not clips or len(clips) > 20:
            raise ControlDenied("nonempty clip list required")
        if len(brief) > 2000:
            raise ControlDenied("brief too long")
        if any((ord(ch) < 32 and ch not in "\t\n\r") or ord(ch) == 127 for ch in brief):
            raise ControlDenied("brief contains control characters")
        brief = self._screen_brief(brief)
        ranges = []
        for index, clip in enumerate(clips, 1):
            if type(clip) is not dict or set(clip) - {
                "start_seconds",
                "duration_seconds",
                "label",
            }:
                raise ControlDenied("invalid clip specification")
            start = _seconds(clip.get("start_seconds"))
            duration = _seconds(clip.get("duration_seconds"))
            label = clip.get("label", f"clip-{index}")
            if start < 0 or not 0 < duration <= 120 or type(label) is not str:
                raise ControlDenied("invalid clip range or label")
            ranges.append((start, duration, label))
        return directory, source, ranges, brief, platform, use_ollama

    def _screen_brief(self, brief):
        """Screen the brief with Jarvis injection defense before any prompt use.

        Uses the attached gateway (which also blocks vault secrets) when present,
        otherwise the deterministic Firewall directly. Fails closed.
        """
        from hub.security.firewall import Firewall, ScreeningDenied, Source
        from hub.security.gateway import EmergencyStopped, GatewayDenied

        try:
            if self.gateway is not None:
                screened = self.gateway.screen(Source.AGENT, brief)
            else:
                screened = Firewall().screen(Source.AGENT, brief)
        except EmergencyStopped:
            raise
        except (ScreeningDenied, GatewayDenied):
            raise ControlDenied("brief failed injection screening") from None
        if type(screened) is not str:
            raise ControlDenied("brief failed injection screening")
        return screened

    def _caption(self, brief, platform, use_ollama):
        copy = _offline(brief, platform)
        source = "offline_fallback"
        if use_ollama and self.runner is not None:
            self._safe()
            try:
                if isinstance(self.runner, LocalOllamaRunner) and any(
                    not node.endpoint.startswith("http://127.0.0.1:")
                    for node in self.runner.pool.nodes
                ):
                    raise RuntimeError("Wave 1 requires loopback Ollama nodes")
                response = self.runner.run_generate(
                    self.model,
                    f"Write a short {platform} hook, caption and hashtags for this topic as JSON with keys hook, caption, hashtags (array of strings): {brief}",
                    task_kind="general",
                    privacy="private",
                )
                generated = json.loads(response["response"])
                if (
                    type(generated) is dict
                    and all(
                        type(generated.get(k)) is str and generated[k].strip()
                        for k in ("hook", "caption")
                    )
                    and type(generated.get("hashtags")) is list
                    and generated["hashtags"]
                    and all(
                        type(tag) is str and re.fullmatch(r"#\w+", tag)
                        for tag in generated["hashtags"]
                    )
                ):
                    copy = {key: generated[key] for key in copy}
                    source = "ollama"
            except RunnerSafetyError:
                raise
            except Exception:
                pass
            self._checkpoint()
        return {**copy, "caption_source": source, "platform": platform}

    def _normalize_loudness(self, clip, directory, index):
        """Opt-in post-process (``--ffmpeg-skill-loudness``): normalize
        ``clip``'s loudness in place, writing only inside the staging root,
        via the vendored ffmpeg-skill scripts. A missing/unavailable tool or
        a failed normalize/verify leaves ``clip`` exactly as rendered — this
        step never raises and the caller's existing probe/hash/validate
        block always runs against whatever ``clip`` ends up containing."""
        if not ffmpeg_skill.available():
            return
        self._safe()
        normalized = jail_path(
            self.staging_root, directory / f"clip_{index}.loudnorm.mp4"
        )
        try:
            result = ffmpeg_skill.normalize_loudness(
                clip,
                normalized,
                staging_root=self.staging_root,
                target_lufs=self.loudness_target_lufs,
            )
            if not result.get("ok") or not normalized.is_file():
                return
            checked = ffmpeg_skill.probe(normalized)
            if not checked.get("ok"):
                return
            os.replace(normalized, clip)
        finally:
            if normalized.exists():
                normalized.unlink(missing_ok=True)
            self._checkpoint()

    def _render(
        self, source, directory, index, start, duration, label, video_index, has_audio
    ):
        clip = jail_path(self.staging_root, directory / f"clip_{index}.mp4")
        thumb = jail_path(self.staging_root, directory / f"thumb_{index}.jpg")
        self._safe()
        _run(
            [
                "ffmpeg",
                "-nostdin",
                "-n",
                "-ss",
                str(start),
                *_LOCAL_INPUT,
                "-i",
                str(source),
                "-t",
                str(duration),
                "-map",
                f"0:{video_index}",
                "-vf",
                "scale=1080:1920:force_original_aspect_ratio=increase,crop=1080:1920,setsar=1",
                "-c:v",
                "libx264",
                "-pix_fmt",
                "yuv420p",
                "-preset",
                "veryfast",
                "-movflags",
                "+faststart",
                *(
                    ["-map", "0:a:0", "-c:a", "aac", "-b:a", "128k"]
                    if has_audio
                    else ["-an"]
                ),
                str(clip),
            ]
        )
        if self.ffmpeg_skill_loudness and has_audio:
            self._normalize_loudness(clip, directory, index)
        self._safe()
        _run(
            [
                "ffmpeg",
                "-nostdin",
                "-n",
                *_LOCAL_INPUT,
                "-i",
                str(clip),
                "-frames:v",
                "1",
                "-q:v",
                "3",
                str(thumb),
            ]
        )
        self._checkpoint()
        info = _probe(clip)
        video = _video(info)
        if (video["width"], video["height"], video["codec_name"]) != (
            1080,
            1920,
            "h264",
        ) or not thumb.stat().st_size:
            raise RuntimeError("invalid rendered clip")
        with clip.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        return {
            "file": clip.name,
            "thumbnail": thumb.name,
            "label": label,
            "start_seconds": start,
            "width": video["width"],
            "height": video["height"],
            "duration_seconds": float(info["format"]["duration"]),
            "video_codec": video["codec_name"],
            "size_bytes": clip.stat().st_size,
            "sha256": digest,
        }

    def __call__(self, job: dict) -> dict:
        try:
            self._checkpoint()
            if self.gateway is not None:
                self.gateway.ensure_secret_free(job["payload"])
                self.gateway.audit.event("allow", "wave1_clip_start")
            result = self._execute(job)
        except Exception:
            if self.gateway is not None:
                self.gateway.audit.event("deny", "wave1_clip_failed")
            raise
        if self.gateway is not None:
            self.gateway.audit.event("allow", "wave1_clip_staged")
        return result

    def _execute(self, job):
        directory, source, ranges, brief, platform, use_ollama = self._validate(job)
        self._safe()
        info = _probe(source)
        video = _video(info)
        length = _seconds(float(info["format"]["duration"]))
        if any(start >= length for start, _, _ in ranges):
            raise ControlDenied("clip starts beyond source duration")
        has_audio = any(s["codec_type"] == "audio" for s in info["streams"])
        self.staging_root.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(prefix="wave1-", dir=self.staging_root) as temp:
            work = jail_path(self.staging_root, temp)
            clips = [
                self._render(
                    source,
                    work,
                    index,
                    start,
                    min(duration, length - start),
                    label,
                    video["index"],
                    has_audio,
                )
                for index, (start, duration, label) in enumerate(ranges, 1)
            ]
            manifest = {
                "workflow": "wave1_clip",
                "job_slug": directory.name,
                "staging_only": True,
                "auto_post": False,
                "external_publish": False,
                "zero_api_keys_required": True,
                "clips": clips,
                **self._caption(brief, platform, use_ollama),
            }
            self._checkpoint()
            if self.gateway is not None:
                self.gateway.ensure_secret_free(manifest)
            pending = jail_path(self.staging_root, work / "manifest.tmp")
            pending.write_text(
                json.dumps(manifest, indent=2, allow_nan=False), encoding="utf-8"
            )
            os.replace(pending, jail_path(self.staging_root, work / "manifest.json"))
            self._checkpoint()
            jail_path(self.staging_root, directory)
            if directory.exists() or directory.is_symlink():
                raise ControlDenied("staging directory already exists")
            work.rename(directory)
        return {
            "manifest": str(directory / "manifest.json"),
            "clip_count": len(clips),
            "staging_only": True,
            "auto_post": False,
            "caption_source": manifest["caption_source"],
        }
