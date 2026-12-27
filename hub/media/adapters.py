"""Fixed argument plans; only explicitly injected inert host adapters are allowed."""

from pathlib import Path
from urllib.parse import urlsplit

from hub.control.gate import ControlDenied
from hub.errors import IntegrationUnavailable


def jail_path(root, path):
    path = Path(path).resolve()
    if not path.is_relative_to(Path(root).resolve()):
        raise ControlDenied("media path outside store jail")
    return path


def arguments(step, root, directory, source_url=None):
    directory = jail_path(root, directory)
    source = str(jail_path(root, directory / "source.mp4"))
    captions = str(jail_path(root, directory / "captions.srt"))
    output = str(jail_path(root, directory / "vertical.mp4"))
    if step == "ytdlp":
        try:
            url = urlsplit(source_url)
        except (TypeError, ValueError):
            raise ControlDenied("rights source URL invalid") from None
        if (
            url.scheme != "https"
            or not url.hostname
            or url.username is not None
            or url.password is not None
            or url.query
            or url.fragment
            or any(c.isspace() or ord(c) < 32 for c in source_url)
        ):
            raise ControlDenied("rights source URL invalid")
        return ["yt-dlp", "--no-playlist", "--output", source, "--", source_url]
    if step == "whisper":
        return [
            "whisper.cpp",
            "--file",
            source,
            "--output-srt",
            "--output-file",
            captions,
        ]
    if step == "ffmpeg":
        return [
            "ffmpeg",
            "-i",
            source,
            "-i",
            captions,
            "-vf",
            "scale=1080:1920",
            "-c:s",
            "mov_text",
            output,
        ]
    raise ControlDenied("unknown media step")


def _plan(step, root, directory, source_url, fake):
    if fake is None:
        # TODO: separately review and authorize a real binary integration.
        raise IntegrationUnavailable(f"{step} binary disabled")
    argv = arguments(step, root, directory, source_url)
    fake(list(argv))
    return argv


def plan_ytdlp(root=None, directory=None, source_url=None, *, fake=None):
    return _plan("ytdlp", root, directory, source_url, fake)


def plan_whisper(root=None, directory=None, *, fake=None):
    return _plan("whisper", root, directory, None, fake)


def plan_ffmpeg(root=None, directory=None, *, fake=None):
    return _plan("ffmpeg", root, directory, None, fake)
