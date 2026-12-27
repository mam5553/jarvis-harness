"""Headless tests for the Opensky Gemini bridge. No real window, clipboard or input is touched."""

import io
import json
from pathlib import Path

import pytest

from hub.control import opensky_gemini_bridge as gb
from hub.control.opensky import WindowInfo
from hub.control.opensky_gemini_bridge import BridgeError, BridgePaths

GEMINI = WindowInfo("Gemini", "Gemini.exe", "Chrome_WidgetWin_0", 101, 5001)
NOTEPAD = WindowInfo("Untitled - Notepad", "notepad.exe", "Notepad", 102, 5002)
BROWSER = WindowInfo("Gemini", "chrome.exe", "Chrome_WidgetWin_1", 103, 5003)
WALLET = WindowInfo("Gemini Phantom", "Gemini.exe", "Chrome_WidgetWin_0", 104, 5004)
TERMINAL = WindowInfo(
    "Gemini", "WindowsTerminal.exe", "CASCADIA_HOSTING_WINDOW_CLASS", 105, 5005
)
EDITOR = WindowInfo("notes", "notepad.exe", "Notepad", 106, 5006)


def fake(prefix, body):
    """Build secret-shaped fixtures at runtime so no credential pattern is stored in source."""
    return prefix + body


SECRETS = {
    "private key block": "-----BEGIN "
    + "RSA PRIVATE KEY"
    + "-----\nabc\n-----END-----",
    "bearer token": "Authorization: " + "Bearer " + "abc123DEF456ghi789",
    "openai style key": "key " + fake("sk-", "A1b2C3d4E5f6G7h8I9j0"),
    "google api key": fake("AI" + "za", "SyA" + "b" * 32),
    "github token": fake("gh" + "p_", "a" * 36),
    "slack token": fake("xo" + "xb-", "1234567890-abcdef"),
    "aws access key id": fake("AK" + "IA", "ABCDEFGHIJKLMNOP"),
    "jwt": "eyJ"
    + "hbGciOiJIUzI1NiJ9"
    + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0."
    + "dozjgNryP4J3jVmNHl0w5N",
    "webhook secret name": "use " + "JARVIS_" + "WEBHOOK_SECRET" + " here",
    "credential assignment": "pass" + "word" + ": hunter2hunter2",
    "seed phrase label": "my recovery " + "phrase is below",
    "email address": "write to " + "someone" + "@" + "example.com",
    "ssn": "ssn " + "123-45-" + "6789",
    "phone": "call " + "555-555-" + "0142",
    "card": "card " + "4111 1111 1111 " + "1111",
    "hex secret": "k " + "a1" * 32,
    "seed words": "abandon ability able about above absent absorb abstract absurd abuse access accident",
}


@pytest.fixture
def paths(tmp_path):
    p = BridgePaths(tmp_path / "gemini_bridge")
    p.ensure()
    return p


class FakeDesktop:
    def __init__(
        self,
        windows=(GEMINI, EDITOR),
        foreground_after_focus=GEMINI,
        clipboard="old clip",
    ):
        self.windows = list(windows)
        self.foreground = EDITOR
        self.foreground_after_focus = foreground_after_focus
        self.clipboard = clipboard
        self.cursor = (640, 480)
        self.calls = []
        self.pasted = []

    def visible_windows(self):
        self.calls.append("visible")
        return list(self.windows)

    def foreground_window(self):
        return self.foreground

    def foreground_handle(self):
        return self.foreground.handle if self.foreground else None

    def focus(self, window):
        self.calls.append(("focus", window.handle))
        self.foreground = self.foreground_after_focus

    def restore_foreground(self, handle):
        self.calls.append(("restore", handle))
        for w in self.windows:
            if w.handle == handle:
                self.foreground = w

    def cursor_pos(self):
        return self.cursor

    def set_cursor_pos(self, pos):
        self.calls.append(("cursor", pos))
        self.cursor = pos

    def get_clipboard_text(self):
        return self.clipboard

    def clear_clipboard(self):
        self.calls.append(("clip-clear",))
        self.clipboard = None

    def set_clipboard_text(self, text):
        self.calls.append(("clip", text[:20]))
        self.clipboard = text

    def paste_and_enter(self):
        self.calls.append("paste_enter")
        self.pasted.append(self.clipboard)


def approve_yes(job_id, preview, window):
    return True


def approve_no(job_id, preview, window):
    return False


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def log_rows(paths):
    if not paths.log.exists():
        return []
    return [
        json.loads(line)
        for line in paths.log.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


# ---------------------------------------------------------------- scrubber


@pytest.mark.parametrize("label", sorted(SECRETS))
def test_scrubber_blocks_secrets_and_pii(label):
    assert gb.scan_sensitive("Please review this. " + SECRETS[label]), label


@pytest.mark.parametrize(
    "text",
    [
        "pass\u200bword: fixture",
        "ｐａｓｓｗｏｒｄ： fixture",
        "pass\u200dword: fixture",
    ],
)
def test_scrubber_detects_normalized_sensitive_patterns(text):
    assert "credential assignment" in gb.scan_sensitive(text)


def test_scrubber_allows_ordinary_prompt():
    text = (
        "Review the Jarvis trajectory watchdog design and list edge cases. "
        "Focus on stale sensor readings, clock jumps, and restart behavior. "
        "Return a numbered list with a short rationale for each item."
    )
    assert gb.scan_sensitive(text) == []


def test_scrubber_error_does_not_echo_secret():
    with pytest.raises(BridgeError) as exc:
        gb.require_clean(SECRETS["email address"])
    assert "someone" not in str(exc.value)


# ---------------------------------------------------------------- stage


def test_stage_writes_inbox_with_outbox_footer(paths):
    target = gb.stage_prompt("Summarize the dashboard audit.", "job-1", paths)
    assert target == paths.inbox / "job-1.md"
    body = target.read_text(encoding="utf-8")
    assert "Summarize the dashboard audit." in body
    assert "outbox/job-1.md" in body
    assert str(paths.root) not in body
    assert "OUTPUT INSTRUCTIONS" in body
    assert log_rows(paths)[-1]["event"] == "staged"


def test_stage_generates_job_id_and_refuses_reuse(paths):
    target = gb.stage_prompt("Draft test scenarios.", paths=paths)
    assert gb.JOB_ID_RE.match(target.stem)
    with pytest.raises(BridgeError):
        gb.stage_prompt("again", target.stem, paths)


def test_stage_blocks_secret_without_writing(paths):
    with pytest.raises(BridgeError):
        gb.stage_prompt("token " + SECRETS["bearer token"], "leak", paths)
    assert not (paths.inbox / "leak.md").exists()


@pytest.mark.parametrize("bad", ["../escape", "a/b", "", "a b", ".hidden", "x" * 65])
def test_stage_rejects_bad_job_ids(paths, bad):
    with pytest.raises(BridgeError):
        gb.stage_prompt("hello", bad, paths)


def test_stage_rejects_empty(paths):
    with pytest.raises(BridgeError):
        gb.stage_prompt("   ", "empty", paths)


# ---------------------------------------------------------------- rate limiter


def _attempt(paths, ts):
    paths.log.parent.mkdir(parents=True, exist_ok=True)
    with paths.log.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"event": "send_attempt", "job_id": "x", "ts": ts}) + "\n")


def test_rate_limit_cooldown(paths):
    now = 1_800_000_000.0
    _attempt(paths, now - 60)
    with pytest.raises(BridgeError, match="cooldown"):
        gb.check_rate_limit(paths, now)
    gb.check_rate_limit(paths, now + 61)


def test_rate_limit_daily_cap(paths):
    import datetime as dt

    noon = dt.datetime(2026, 12, 26, 9, 0).timestamp()
    for i in range(10):
        _attempt(paths, noon + i * 300)
    with pytest.raises(BridgeError, match="daily cap"):
        gb.check_rate_limit(paths, noon + 10 * 300)
    # next local day resets the cap
    gb.check_rate_limit(paths, noon + 24 * 3600)


def test_daily_cap_configurable_but_never_above_ten():
    assert gb.daily_cap({}) == 10
    assert gb.daily_cap({"OPENSKY_GEMINI_MAX_PER_DAY": "4"}) == 4
    assert gb.daily_cap({"OPENSKY_GEMINI_MAX_PER_DAY": "50"}) == 10
    assert gb.daily_cap({"OPENSKY_GEMINI_MAX_PER_DAY": "0"}) == 1


def test_lower_configured_cap_is_enforced(paths):
    now = 1_800_000_000.0
    for i in range(3):
        _attempt(paths, now - 1000 - i * 300)
    with pytest.raises(BridgeError, match="daily cap"):
        gb.check_rate_limit(paths, now, cap=3)


def test_corrupt_log_refuses(paths):
    paths.log.write_text("{not json\n", encoding="utf-8")
    with pytest.raises(BridgeError, match="corrupt"):
        gb.check_rate_limit(paths, 1_800_000_000.0)


# ---------------------------------------------------------------- window allowlist


@pytest.mark.parametrize(
    "window", [NOTEPAD, BROWSER, WALLET, TERMINAL, EDITOR, None, "Gemini"]
)
def test_allowlist_rejects_non_gemini_windows(window):
    assert not gb.is_gemini_window(window)


def test_allowlist_accepts_gemini_desktop_app():
    assert gb.is_gemini_window(GEMINI)


def test_allowlist_accepts_real_chromium_class_of_gemini_desktop_app():
    real = WindowInfo("Gemini", "Gemini.exe", "Chrome_WidgetWin_1", 201, 6001)
    assert gb.is_gemini_window(real)
    # Same Chromium class in a real browser process stays rejected.
    assert not gb.is_gemini_window(
        WindowInfo("Gemini", "chrome.exe", "Chrome_WidgetWin_1", 1, 2)
    )
    assert not gb.is_gemini_window(
        WindowInfo("Gemini", "msedge.exe", "Chrome_WidgetWin_1", 1, 2)
    )


def test_find_gemini_requires_exactly_one():
    with pytest.raises(BridgeError, match="not found"):
        gb.find_gemini_window(FakeDesktop(windows=(NOTEPAD, BROWSER)))
    second = WindowInfo("Gemini", "Gemini.exe", "Chrome_WidgetWin_0", 201, 6001)
    with pytest.raises(BridgeError, match="more than one"):
        gb.find_gemini_window(FakeDesktop(windows=(GEMINI, second)))
    assert gb.find_gemini_window(FakeDesktop()) == GEMINI


def test_send_refuses_when_no_gemini_window(paths):
    gb.stage_prompt("hello", "w1", paths)
    desk = FakeDesktop(windows=(NOTEPAD, BROWSER, TERMINAL))
    with pytest.raises(BridgeError, match="not found"):
        gb.send_job(
            "w1", desktop=desk, approver=approve_yes, paths=paths, sleep=lambda s: None
        )
    assert "paste_enter" not in desk.calls


def test_send_aborts_if_gemini_not_foreground_after_focus(paths):
    gb.stage_prompt("hello", "w2", paths)
    desk = FakeDesktop(foreground_after_focus=NOTEPAD)
    with pytest.raises(BridgeError, match="foreground"):
        gb.send_job(
            "w2", desktop=desk, approver=approve_yes, paths=paths, sleep=lambda s: None
        )
    assert "paste_enter" not in desk.calls
    assert desk.clipboard == "old clip"


# ---------------------------------------------------------------- approval gate


def test_send_blocks_unapproved(paths):
    gb.stage_prompt("hello", "a1", paths)
    desk = FakeDesktop()
    with pytest.raises(BridgeError, match="not approved"):
        gb.send_job(
            "a1", desktop=desk, approver=approve_no, paths=paths, sleep=lambda s: None
        )
    assert "paste_enter" not in desk.calls
    assert not any(r["event"] == "send_attempt" for r in log_rows(paths))


def test_send_blocks_truthy_non_true_approval(paths):
    gb.stage_prompt("hello", "a2", paths)
    desk = FakeDesktop()
    with pytest.raises(BridgeError, match="not approved"):
        gb.send_job(
            "a2",
            desktop=desk,
            approver=lambda *a: "yes",
            paths=paths,
            sleep=lambda s: None,
        )
    assert "paste_enter" not in desk.calls


class FakeTTY(io.StringIO):
    def __init__(self, text="", tty=True):
        super().__init__(text)
        self._tty = tty

    def isatty(self):
        return self._tty


def test_console_approver_requires_exact_phrase():
    out = FakeTTY()
    assert (
        gb.console_approver("j1", "preview", GEMINI, FakeTTY("APPROVE j1\n"), out)
        is True
    )
    assert (
        "j1" in out.getvalue()
        and "preview" in out.getvalue()
        and "Gemini" in out.getvalue()
    )
    assert (
        gb.console_approver("j1", "preview", GEMINI, FakeTTY("yes\n"), FakeTTY())
        is False
    )
    assert (
        gb.console_approver("j1", "preview", GEMINI, FakeTTY("APPROVE j2\n"), FakeTTY())
        is False
    )
    assert gb.console_approver("j1", "preview", GEMINI, FakeTTY(""), FakeTTY()) is False


def test_console_approver_refuses_non_interactive_input():
    piped = FakeTTY("APPROVE j1\n", tty=False)
    assert gb.console_approver("j1", "preview", GEMINI, piped, FakeTTY()) is False
    assert (
        gb.console_approver(
            "j1", "preview", GEMINI, FakeTTY("APPROVE j1\n"), FakeTTY(tty=False)
        )
        is False
    )


def test_default_send_is_never_unattended(paths, monkeypatch):
    gb.stage_prompt("hello", "a3", paths)
    monkeypatch.setattr(gb.sys, "stdin", FakeTTY("APPROVE a3\n", tty=False))
    desk = FakeDesktop()
    with pytest.raises(BridgeError, match="not approved"):
        gb.send_job("a3", desktop=desk, paths=paths, sleep=lambda s: None)
    assert "paste_enter" not in desk.calls


# ---------------------------------------------------------------- approved send


def test_approved_send_pastes_once_and_restores(paths):
    gb.stage_prompt("Summarize this.", "s1", paths)
    desk = FakeDesktop()
    clock = Clock()
    result = gb.send_job(
        "s1",
        desktop=desk,
        approver=approve_yes,
        paths=paths,
        clock=clock,
        sleep=lambda s: None,
    )
    assert result["sent"] is True
    assert desk.calls.count("paste_enter") == 1
    assert "Summarize this." in desk.pasted[0]
    assert "outbox/s1.md" in desk.pasted[0]
    assert str(paths.root) not in desk.pasted[0]
    assert desk.clipboard == "old clip"
    assert ("restore", EDITOR.handle) in desk.calls
    assert ("cursor", (640, 480)) in desk.calls
    assert [r["event"] for r in log_rows(paths) if r["event"] != "staged"] == [
        "send_attempt",
        "sent",
    ]


def test_send_counts_once_toward_limits(paths):
    gb.stage_prompt("one", "s2", paths)
    gb.stage_prompt("two", "s3", paths)
    clock = Clock()
    gb.send_job(
        "s2",
        desktop=FakeDesktop(),
        approver=approve_yes,
        paths=paths,
        clock=clock,
        sleep=lambda s: None,
    )
    desk = FakeDesktop()
    with pytest.raises(BridgeError, match="cooldown"):
        gb.send_job(
            "s3",
            desktop=desk,
            approver=approve_yes,
            paths=paths,
            clock=clock,
            sleep=lambda s: None,
        )
    assert "paste_enter" not in desk.calls
    clock.t += 121
    gb.send_job(
        "s3",
        desktop=desk,
        approver=approve_yes,
        paths=paths,
        clock=clock,
        sleep=lambda s: None,
    )
    assert "paste_enter" in desk.calls


def test_send_requires_staged_prompt(paths):
    with pytest.raises(BridgeError, match="no staged"):
        gb.send_job(
            "missing",
            desktop=FakeDesktop(),
            approver=approve_yes,
            paths=paths,
            sleep=lambda s: None,
        )


def test_send_rechecks_prompt_for_secrets(paths):
    gb.stage_prompt("clean", "s4", paths)
    staged = paths.inbox / "s4.md"
    staged.write_text(
        staged.read_text(encoding="utf-8") + "\n" + SECRETS["email address"],
        encoding="utf-8",
    )
    desk = FakeDesktop()
    with pytest.raises(BridgeError, match="sensitive"):
        gb.send_job(
            "s4", desktop=desk, approver=approve_yes, paths=paths, sleep=lambda s: None
        )
    assert "paste_enter" not in desk.calls


# ---------------------------------------------------------------- outbox watcher


class FakeTime:
    def __init__(self):
        self.t = 0.0
        self.hooks = []

    def clock(self):
        return self.t

    def sleep(self, seconds):
        self.t += seconds
        for hook in list(self.hooks):
            hook(self.t)


def test_watch_detects_stable_file(paths):
    ft = FakeTime()
    target = paths.outbox / "r1.md"
    writes = {"n": 0}

    def writer(t):
        if t >= 2 and writes["n"] == 0:
            target.write_text("# partial", encoding="utf-8")
            writes["n"] = 1
        elif t >= 4 and writes["n"] == 1:
            target.write_text("# partial\n\nfull answer\n", encoding="utf-8")
            writes["n"] = 2

    ft.hooks.append(writer)
    content = gb.wait_for_outbox(
        "r1", paths, timeout=60, poll=2, clock=ft.clock, sleep=ft.sleep
    )
    assert content == "# partial\n\nfull answer\n"
    assert writes["n"] == 2
    assert ft.t >= 8


def test_watch_ignores_empty_file_until_written(paths):
    ft = FakeTime()
    target = paths.outbox / "r2.md"
    target.write_text("", encoding="utf-8")

    written = []

    def writer(t):
        # Write the answer once. Rewriting on every poll would keep changing the
        # modification time, so the stability check could never settle.
        if t >= 4 and not written:
            target.write_text("answer", encoding="utf-8")
            written.append(t)

    ft.hooks.append(writer)
    assert (
        gb.wait_for_outbox(
            "r2", paths, timeout=60, poll=2, clock=ft.clock, sleep=ft.sleep
        )
        == "answer"
    )


def test_watch_times_out(paths):
    ft = FakeTime()
    with pytest.raises(BridgeError, match="timed out"):
        gb.wait_for_outbox(
            "nope", paths, timeout=10, poll=2, clock=ft.clock, sleep=ft.sleep
        )


def test_archive_moves_completed_prompt(paths):
    gb.stage_prompt("done soon", "r3", paths)
    moved = gb.archive_job("r3", paths)
    assert moved == paths.archive / "r3.md"
    assert moved.exists() and not (paths.inbox / "r3.md").exists()


def test_notify_invokes_webhook_with_expected_args(monkeypatch, tmp_path):
    monkeypatch.setenv(
        gb.WEBHOOK_SCRIPT_ENV_VAR, str(tmp_path / "send_worker_webhook.py")
    )
    seen = {}

    class Result:
        returncode = 0

    def runner(command, **kwargs):
        seen["command"] = command
        return Result()

    assert gb.notify_completed("r4", runner=runner, python="py.exe") == 0
    cmd = seen["command"]
    assert cmd[2:] == [
        "--worker",
        "gemini-bridge",
        "--event",
        "completed",
        "--task",
        "r4",
        "--summary",
        "Gemini bridge answer ready for r4",
    ]
    assert cmd[1].endswith("send_worker_webhook.py")


# ---------------------------------------------------------------- CLI


def test_cli_stage_and_status(paths, capsys):
    import importlib.util

    script = (
        Path(__file__).resolve().parents[1] / "scripts" / "opensky_gemini_bridge.py"
    )
    spec = importlib.util.spec_from_file_location("opensky_gemini_bridge_cli", script)
    cli = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli)
    assert (
        cli.main(
            [
                "--root",
                str(paths.root),
                "stage",
                "--text",
                "Plan QA checks.",
                "--job-id",
                "c1",
            ]
        )
        == 0
    )
    assert (paths.inbox / "c1.md").exists()
    assert (
        cli.main(
            [
                "--root",
                str(paths.root),
                "stage",
                "--text",
                SECRETS["ssn"],
                "--job-id",
                "c2",
            ]
        )
        == 2
    )
    assert not (paths.inbox / "c2.md").exists()
    assert cli.main(["--root", str(paths.root), "status"]) == 0
    out = capsys.readouterr()
    assert "STAGED c1" in out.out and "REFUSED" in out.err
