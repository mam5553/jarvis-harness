"""Opensky Gemini bridge: stage scrubbed prompts for the Gemini Windows desktop app.

File-based exchange only. Prompts are staged into gemini_bridge/inbox, a human-approved
send pastes ONE staged prompt into the allowlisted Gemini desktop window, and Gemini
saves its answer as Markdown into gemini_bridge/outbox through its Connected Local
Folder (Task mode). Answers are read from files; the screen is never scraped.

Safety properties:
- stage refuses (does not redact-and-continue) any prompt containing secrets or PII.
- send needs an interactive per-run approval typed by a person at a console; there is
  no flag, environment variable, or piped input that can approve a send.
- send is limited to 10 runs per local day and a 120 second cooldown between sends.
- only the Gemini desktop app window (process Gemini.exe) may receive input, and the
  existing Opensky blocklist (browsers, wallets, banking, password managers) still applies.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import re
import subprocess
import sys
import time
import unicodedata
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from .opensky import BLOCKLIST_TERMS, WindowInfo
from hub.encoded_image import DATA_IMAGE_URI, contains_encoded_image

# Generic per-user default; override with OPENSKY_GEMINI_BRIDGE_ROOT.
BRIDGE_ROOT = Path.home() / ".jarvis" / "gemini_bridge"
# Completion webhooks are opt-in: set OPENSKY_GEMINI_WEBHOOK_SCRIPT to a script path.
WEBHOOK_SCRIPT_ENV_VAR = "OPENSKY_GEMINI_WEBHOOK_SCRIPT"
BRIDGE_ROOT_ENV_VAR = "OPENSKY_GEMINI_BRIDGE_ROOT"

MAX_DAILY_SENDS = 10
MIN_COOLDOWN_SECONDS = 120
MAX_PROMPT_CHARS = 200_000
JOB_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")

GEMINI_PROCESS = "gemini.exe"
GEMINI_TITLE_PREFIX = "gemini"
TERMINAL_PROCESSES = frozenset(
    {
        "windowsterminal.exe",
        "openconsole.exe",
        "powershell.exe",
        "pwsh.exe",
        "cmd.exe",
        "conhost.exe",
        "wt.exe",
    }
)


class BridgeError(Exception):
    """Any refusal by the bridge. The message never contains prompt secrets."""


# --------------------------------------------------------------------------- scrubber

_WORD = r"[a-z]+"
_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("openssh/pgp private key", re.compile(r"BEGIN (?:OPENSSH|PGP) PRIVATE KEY")),
    ("bearer token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}")),
    ("openai/anthropic style key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}")),
    ("google api key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}")),
    (
        "github token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"),
    ),
    ("slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("aws access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    ),
    (
        "webhook/secret variable name",
        re.compile(
            r"(?i)\b[A-Z0-9_]*(?:WEBHOOK_SECRET|API_KEY|SECRET_KEY|PRIVATE_KEY|ACCESS_TOKEN|AUTH_TOKEN)\b"
        ),
    ),
    (
        "credential assignment",
        re.compile(
            r"(?i)\b(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|seed)\b\s*[:=]\s*\S+"
        ),
    ),
    (
        "seed/recovery phrase label",
        re.compile(r"(?i)\b(?:seed|recovery|mnemonic|secret)\s+(?:phrase|words)\b"),
    ),
    (
        "email address",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    ("us social security number", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    (
        "phone number",
        re.compile(
            r"(?<!\d)(?:\+?1[\s.-]?)?(?:\(\d{3}\)\s?|\d{3}[\s.-])\d{3}[\s.-]\d{4}(?!\d)"
        ),
    ),
    ("long hex secret", re.compile(r"\b(?:0x)?[0-9a-fA-F]{64}\b")),
    ("solana-style base58 secret", re.compile(r"\b[1-9A-HJ-NP-Za-km-z]{80,90}\b")),
)
_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_PHRASE_RE = re.compile(r"\b" + _WORD + r"(?:[ \t]+" + _WORD + r"){11,23}\b")
_COMMON_WORDS = frozenset(
    """the a an and or of to in on for with is are was were be this that it as at by from
    not but you your we our they their i me my he she his her have has had do does did will
    would can could should if then than so all any each which what when where who how""".split()
)


def _luhn_ok(digits: str) -> bool:
    total = 0
    for index, ch in enumerate(reversed(digits)):
        n = int(ch)
        if index % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _looks_like_seed_phrase(text: str) -> bool:
    for match in _PHRASE_RE.finditer(text.lower()):
        words = match.group(0).split()
        if len(words) not in (12, 15, 18, 21, 24):
            continue
        if any(len(w) > 8 for w in words):
            continue
        common = sum(1 for w in words if w in _COMMON_WORDS)
        if common <= len(words) // 4:
            return True
    return False


def scan_sensitive(text: str) -> list[str]:
    """Return labels of secret/PII categories found. Never returns the matched values."""
    if type(text) is not str:
        raise BridgeError("prompt must be text")
    normalized = "".join(
        char
        for char in unicodedata.normalize("NFKC", text)
        if unicodedata.category(char) != "Cf"
    )
    return list(
        dict.fromkeys(_scan_sensitive_form(text) + _scan_sensitive_form(normalized))
    )


def _scan_sensitive_form(text: str) -> list[str]:
    found: list[str] = []
    for label, pattern in _PATTERNS:
        if pattern.search(text):
            found.append(label)
    for match in _CARD_RE.finditer(text):
        digits = re.sub(r"\D", "", match.group(0))
        if 13 <= len(digits) <= 19 and _luhn_ok(digits):
            found.append("payment card number")
            break
    if _looks_like_seed_phrase(text):
        found.append("possible seed phrase word sequence")
    if DATA_IMAGE_URI.search(text):
        found.append("encoded image data URI")
    if contains_encoded_image(text):
        found.append("base64-encoded image payload")
    return found


def require_clean(text: str) -> None:
    hits = scan_sensitive(text)
    if hits:
        raise BridgeError(
            "blocked: prompt contains sensitive content (" + ", ".join(hits) + ")"
        )


# --------------------------------------------------------------------------- paths


def _default_bridge_root() -> Path:
    """Overridable via BRIDGE_ROOT_ENV_VAR so tests never touch the real bridge folder."""
    override = os.environ.get(BRIDGE_ROOT_ENV_VAR)
    return Path(override) if override else BRIDGE_ROOT


@dataclass(frozen=True)
class BridgePaths:
    root: Path = field(default_factory=_default_bridge_root)

    @property
    def inbox(self) -> Path:
        return self.root / "inbox"

    @property
    def outbox(self) -> Path:
        return self.root / "outbox"

    @property
    def archive(self) -> Path:
        return self.root / "archive"

    @property
    def log(self) -> Path:
        return self.root / "bridge_log.jsonl"

    def ensure(self) -> None:
        for folder in (self.inbox, self.outbox, self.archive):
            folder.mkdir(parents=True, exist_ok=True)


def bridge_status(paths: BridgePaths | None = None) -> dict:
    """Passive, read-only inspection for the dashboard status panel.

    Never calls paths.ensure() and never stages, sends, or archives anything: if the
    bridge root does not exist yet, that is reported honestly instead of being created.
    """
    paths = BridgePaths() if paths is None else paths
    if not paths.root.is_dir():
        return {"root_present": False, "staged_count": 0, "answer_count": 0}
    staged = len(list(paths.inbox.glob("*.md"))) if paths.inbox.is_dir() else 0
    answers = len(list(paths.outbox.glob("*.md"))) if paths.outbox.is_dir() else 0
    return {"root_present": True, "staged_count": staged, "answer_count": answers}


def validate_job_id(job_id: str) -> str:
    if type(job_id) is not str or not JOB_ID_RE.match(job_id):
        raise BridgeError("invalid job id: use 1-64 letters, digits, '-' or '_'")
    return job_id


def new_job_id(now: float | None = None) -> str:
    stamp = _dt.datetime.fromtimestamp(time.time() if now is None else now).strftime(
        "%Y%m%d-%H%M%S"
    )
    return f"gem-{stamp}-{uuid.uuid4().hex[:6]}"


def outbox_footer(job_id: str, paths: BridgePaths) -> str:
    """Footer appended to staged prompts.

    Only bridge-relative names are embedded, never the resolved absolute path,
    so the local user profile path is not sent to the cloud model. The paths
    argument is accepted for call-site compatibility.
    """
    del paths
    return (
        "\n\n---\n"
        "OUTPUT INSTRUCTIONS (required):\n"
        f"1. Save your COMPLETE response as a UTF-8 Markdown file named exactly:\n   outbox/{job_id}.md\n"
        "   Use the connected local bridge folder (Task mode), inside its outbox subfolder. Create the file if it does not exist.\n"
        "2. Put the full answer in that file, not only in chat. Do not modify or delete any other file.\n"
        f"3. When the file is fully written, reply in chat with: DONE {job_id}\n"
    )


# --------------------------------------------------------------------------- stage


def stage_prompt(
    text: str,
    job_id: str | None = None,
    paths: BridgePaths | None = None,
    now: float | None = None,
) -> Path:
    paths = BridgePaths() if paths is None else paths
    if type(text) is not str or not text.strip():
        raise BridgeError("prompt is empty")
    if len(text) > MAX_PROMPT_CHARS:
        raise BridgeError("prompt is too long")
    require_clean(text)
    job_id = new_job_id(now) if job_id is None else validate_job_id(job_id)
    paths.ensure()
    target = paths.inbox / f"{job_id}.md"
    if target.exists() or (paths.archive / f"{job_id}.md").exists():
        raise BridgeError(f"job id already used: {job_id}")
    body = (
        f"<!-- opensky-gemini-bridge job_id={job_id} -->\n{text.strip()}\n"
        + outbox_footer(job_id, paths)
    )
    tmp = target.with_suffix(".md.tmp")
    tmp.write_text(body, encoding="utf-8")
    os.replace(tmp, target)
    _append_log(
        paths,
        {
            "event": "staged",
            "job_id": job_id,
            "ts": time.time() if now is None else now,
        },
    )
    return target


# --------------------------------------------------------------------------- rate guard


def _append_log(paths: BridgePaths, record: dict) -> None:
    paths.root.mkdir(parents=True, exist_ok=True)
    with paths.log.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")


def _read_log(paths: BridgePaths) -> list[dict]:
    if not paths.log.exists():
        return []
    rows = []
    for line in paths.log.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError as exc:
            raise BridgeError("bridge log is corrupt; refusing to send") from exc
        if type(row) is dict:
            rows.append(row)
    return rows


def daily_cap(environ=None) -> int:
    environ = os.environ if environ is None else environ
    raw = environ.get("OPENSKY_GEMINI_MAX_PER_DAY", str(MAX_DAILY_SENDS))
    try:
        value = int(raw)
    except ValueError as exc:
        raise BridgeError("OPENSKY_GEMINI_MAX_PER_DAY must be an integer") from exc
    return max(1, min(MAX_DAILY_SENDS, value))


def check_rate_limit(paths: BridgePaths, now: float, cap: int | None = None) -> None:
    cap = daily_cap() if cap is None else max(1, min(MAX_DAILY_SENDS, cap))
    sends = [row for row in _read_log(paths) if row.get("event") == "send_attempt"]
    today = _dt.datetime.fromtimestamp(now).date()
    todays = [
        row
        for row in sends
        if _dt.datetime.fromtimestamp(float(row["ts"])).date() == today
    ]
    if len(todays) >= cap:
        raise BridgeError(f"daily cap reached ({len(todays)}/{cap} sends today)")
    if sends:
        last = max(float(row["ts"]) for row in sends)
        wait = MIN_COOLDOWN_SECONDS - (now - last)
        if wait > 0:
            raise BridgeError(
                f"cooldown active: wait {int(wait) + 1}s before the next send"
            )


# --------------------------------------------------------------------------- windows


def is_gemini_window(window) -> bool:
    """Strict allowlist: the Gemini Windows desktop app only, and never a blocklisted window."""
    if type(window) is not WindowInfo:
        return False
    if (
        not window.title
        or not window.process
        or not window.handle
        or not window.pid
        or not window.window_class
    ):
        return False
    process = window.process.casefold()
    if process != GEMINI_PROCESS or process in TERMINAL_PROCESSES:
        return False
    if not window.title.strip().casefold().startswith(GEMINI_TITLE_PREFIX):
        return False
    # The Gemini desktop app is Chromium-based (class Chrome_WidgetWin_1), which the
    # Opensky browser-class rule would reject, so apply only the term blocklist here.
    # The process must be exactly Gemini.exe, so no browser process can ever match.
    fields = (window.title, window.process, window.window_class or "")
    if any(term in field.casefold() for field in fields for term in BLOCKLIST_TERMS):
        return False
    return True


def find_gemini_window(desktop) -> WindowInfo:
    try:
        windows = list(desktop.visible_windows())
    except Exception as exc:
        raise BridgeError("could not list windows") from exc
    matches = [w for w in windows if is_gemini_window(w)]
    if not matches:
        raise BridgeError("Gemini desktop app window not found")
    exact = [w for w in matches if w.title.strip().casefold() == GEMINI_TITLE_PREFIX]
    chosen = exact or matches
    if len(chosen) != 1:
        raise BridgeError("more than one Gemini window found; refusing to guess")
    return chosen[0]


class WindowsDesktop:
    """Real Windows adapter (ctypes). Never constructed by tests."""

    def __init__(self):
        if sys.platform != "win32":
            raise BridgeError("Windows desktop adapter requires Windows")
        import ctypes
        from ctypes import wintypes

        from .opensky_windows import OpenskyWindowsAdapter

        self._ctypes = ctypes
        self._wintypes = wintypes
        self._base = OpenskyWindowsAdapter()
        self._user32 = ctypes.windll.user32
        self._kernel32 = ctypes.windll.kernel32

    def visible_windows(self):
        return self._base.visible_windows()

    def foreground_window(self):
        return self._base.foreground_window()

    def foreground_handle(self):
        return self._user32.GetForegroundWindow()

    def focus(self, window):
        if not is_gemini_window(window):
            raise BridgeError("refusing to focus a non-Gemini window")
        self._user32.SetForegroundWindow(window.handle)

    def restore_foreground(self, handle):
        if handle:
            self._user32.SetForegroundWindow(handle)

    def cursor_pos(self):
        point = self._wintypes.POINT()
        if not self._user32.GetCursorPos(self._ctypes.byref(point)):
            return None
        return (point.x, point.y)

    def set_cursor_pos(self, pos):
        if pos is not None:
            self._user32.SetCursorPos(int(pos[0]), int(pos[1]))

    def get_clipboard_text(self):
        CF_UNICODETEXT = 13
        user32, kernel32 = self._user32, self._kernel32
        if not user32.OpenClipboard(None):
            return None
        try:
            user32.GetClipboardData.restype = self._ctypes.c_void_p
            user32.GetClipboardData.argtypes = [self._ctypes.c_uint]
            handle = user32.GetClipboardData(CF_UNICODETEXT)
            if not handle:
                return None
            kernel32.GlobalLock.restype = self._ctypes.c_void_p
            kernel32.GlobalLock.argtypes = [self._ctypes.c_void_p]
            kernel32.GlobalUnlock.argtypes = [self._ctypes.c_void_p]
            ptr = kernel32.GlobalLock(handle)
            if not ptr:
                return None
            try:
                return self._ctypes.wstring_at(ptr)
            finally:
                kernel32.GlobalUnlock(handle)
        finally:
            user32.CloseClipboard()

    def clear_clipboard(self):
        user32 = self._user32
        if not user32.OpenClipboard(None):
            raise BridgeError("could not open clipboard")
        try:
            user32.EmptyClipboard()
        finally:
            user32.CloseClipboard()

    def set_clipboard_text(self, text):
        CF_UNICODETEXT = 13
        GMEM_MOVEABLE = 0x0002
        user32, kernel32 = self._user32, self._kernel32
        data = text.encode("utf-16-le") + b"\x00\x00"
        kernel32.GlobalAlloc.restype = self._ctypes.c_void_p
        kernel32.GlobalAlloc.argtypes = [self._ctypes.c_uint, self._ctypes.c_size_t]
        kernel32.GlobalLock.restype = self._ctypes.c_void_p
        kernel32.GlobalLock.argtypes = [self._ctypes.c_void_p]
        kernel32.GlobalUnlock.argtypes = [self._ctypes.c_void_p]
        handle = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(data))
        if not handle:
            raise BridgeError("clipboard allocation failed")
        ptr = kernel32.GlobalLock(handle)
        self._ctypes.memmove(ptr, data, len(data))
        kernel32.GlobalUnlock(handle)
        if not user32.OpenClipboard(None):
            raise BridgeError("could not open clipboard")
        try:
            user32.EmptyClipboard()
            user32.SetClipboardData.argtypes = [
                self._ctypes.c_uint,
                self._ctypes.c_void_p,
            ]
            if not user32.SetClipboardData(CF_UNICODETEXT, handle):
                raise BridgeError("could not set clipboard")
        finally:
            user32.CloseClipboard()

    def paste_and_enter(self):
        from . import opensky_windows as ow

        ow._send_inputs(
            ow._key_input(ow.VK_CONTROL),
            ow._key_input(ord("V")),
            ow._key_input(ord("V"), up=True),
            ow._key_input(ow.VK_CONTROL, up=True),
        )
        time.sleep(0.3)
        ow._send_inputs(ow._key_input(0x0D), ow._key_input(0x0D, up=True))


# --------------------------------------------------------------------------- approval


def console_approver(
    job_id: str, preview: str, window: WindowInfo, stdin=None, stdout=None
) -> bool:
    """Interactive approval. Requires a real console on both stdin and stdout."""
    stdin = sys.stdin if stdin is None else stdin
    stdout = sys.stdout if stdout is None else stdout
    try:
        interactive = bool(stdin.isatty()) and bool(stdout.isatty())
    except Exception:
        interactive = False
    if not interactive:
        return False
    stdout.write(
        "\n=== OpenSky Gemini bridge: approval required ===\n"
        f"Job id:        {job_id}\n"
        f"Target window: {window.title!r} (process {window.process})\n"
        f"Prompt preview:\n{preview}\n"
        f"Type exactly  APPROVE {job_id}  to send, anything else cancels: "
    )
    stdout.flush()
    answer = stdin.readline()
    return answer.strip() == f"APPROVE {job_id}"


def prompt_preview(text: str, limit: int = 600) -> str:
    text = text.strip()
    return text if len(text) <= limit else text[:limit] + "\n...[truncated]"


# --------------------------------------------------------------------------- send


def send_job(
    job_id: str,
    desktop=None,
    approver=console_approver,
    paths: BridgePaths | None = None,
    clock=time.time,
    sleep=time.sleep,
) -> dict:
    paths = BridgePaths() if paths is None else paths
    job_id = validate_job_id(job_id)
    source = paths.inbox / f"{job_id}.md"
    if not source.is_file():
        raise BridgeError(f"no staged prompt for job {job_id}")
    prompt = source.read_text(encoding="utf-8")
    require_clean(prompt.replace(outbox_footer(job_id, paths), ""))
    check_rate_limit(paths, clock())
    if desktop is None:
        desktop = WindowsDesktop()
    target = find_gemini_window(desktop)

    approved = approver(job_id, prompt_preview(prompt), target) is True
    if not approved:
        _append_log(paths, {"event": "denied", "job_id": job_id, "ts": clock()})
        raise BridgeError("send not approved; nothing was sent")

    # Re-check everything after the human decision: limits, staged file, target window.
    check_rate_limit(paths, clock())
    if source.read_text(encoding="utf-8") != prompt:
        raise BridgeError("staged prompt changed during approval")
    target = find_gemini_window(desktop)

    previous_foreground = desktop.foreground_handle()
    previous_cursor = desktop.cursor_pos()
    previous_clipboard = None
    clipboard_touched = False
    sent = False
    try:
        desktop.focus(target)
        sleep(0.4)
        foreground = desktop.foreground_window()
        if not is_gemini_window(foreground) or foreground.handle != target.handle:
            raise BridgeError(
                "Gemini window did not become foreground; nothing was pasted"
            )
        previous_clipboard = desktop.get_clipboard_text()
        clipboard_touched = True
        desktop.set_clipboard_text(prompt)
        if desktop.get_clipboard_text() != prompt:
            raise BridgeError("clipboard did not accept the prompt; nothing was pasted")
        foreground = desktop.foreground_window()
        if not is_gemini_window(foreground) or foreground.handle != target.handle:
            raise BridgeError("foreground changed before paste; nothing was pasted")
        _append_log(paths, {"event": "send_attempt", "job_id": job_id, "ts": clock()})
        desktop.paste_and_enter()
        sent = True
        sleep(0.5)
    finally:
        try:
            if previous_clipboard is not None:
                desktop.set_clipboard_text(previous_clipboard)
            elif clipboard_touched:
                # The clipboard held no text before; do not leave the prompt behind.
                desktop.clear_clipboard()
        except Exception:
            pass
        try:
            desktop.set_cursor_pos(previous_cursor)
        except Exception:
            pass
        try:
            if previous_foreground and previous_foreground != target.handle:
                desktop.restore_foreground(previous_foreground)
        except Exception:
            pass
    stable = desktop.foreground_window()
    _append_log(
        paths,
        {
            "event": "sent",
            "job_id": job_id,
            "ts": clock(),
            "target_process": target.process,
        },
    )
    return {
        "sent": sent,
        "job_id": job_id,
        "target": target.title,
        "expected_outbox": str(paths.outbox / f"{job_id}.md"),
        "foreground_after": getattr(stable, "title", None),
    }


# --------------------------------------------------------------------------- read / watch


def wait_for_outbox(
    job_id: str,
    paths: BridgePaths | None = None,
    timeout: float = 900.0,
    poll: float = 2.0,
    stable_checks: int = 2,
    clock=time.monotonic,
    sleep=time.sleep,
) -> str:
    paths = BridgePaths() if paths is None else paths
    job_id = validate_job_id(job_id)
    target = paths.outbox / f"{job_id}.md"
    deadline = clock() + timeout
    last = None
    stable = 0
    while True:
        try:
            stat = target.stat()
            current = (stat.st_size, stat.st_mtime_ns)
        except FileNotFoundError:
            current = None
        if current is not None and current[0] > 0:
            if current == last:
                stable += 1
            else:
                stable = 0
            last = current
            if stable >= stable_checks:
                try:
                    return target.read_text(encoding="utf-8-sig")
                except (UnicodeDecodeError, PermissionError):
                    stable = 0
        else:
            last = None
            stable = 0
        if clock() >= deadline:
            raise BridgeError(f"timed out waiting for {target}")
        sleep(poll)


def archive_job(job_id: str, paths: BridgePaths | None = None) -> Path | None:
    paths = BridgePaths() if paths is None else paths
    job_id = validate_job_id(job_id)
    source = paths.inbox / f"{job_id}.md"
    if not source.exists():
        return None
    paths.archive.mkdir(parents=True, exist_ok=True)
    destination = paths.archive / f"{job_id}.md"
    os.replace(source, destination)
    return destination


def notify_completed(
    job_id: str, runner=subprocess.run, python: str | None = None
) -> int:
    job_id = validate_job_id(job_id)
    script = os.environ.get(WEBHOOK_SCRIPT_ENV_VAR, "").strip()
    if not script:
        return 0  # Webhook notifications are opt-in.
    command = [
        python or sys.executable,
        script,
        "--worker",
        "gemini-bridge",
        "--event",
        "completed",
        "--task",
        job_id,
        "--summary",
        f"Gemini bridge answer ready for {job_id}",
    ]
    try:
        result = runner(command, capture_output=True, text=True, timeout=60)
    except Exception:
        return -1
    return int(result.returncode)
