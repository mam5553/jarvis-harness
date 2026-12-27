"""Run unchanged unit tests on a synthetic copy with restricted Python I/O."""

import os
import sys
import tempfile
import subprocess
import unittest
import io
import contextlib
from pathlib import Path


import json
import re
import traceback


def evidence(error):
    kind, value, tb = error
    frames = traceback.extract_tb(tb)
    test = next(
        (f for f in reversed(frames) if Path(f.filename).name.startswith("test_")),
        frames[-1],
    )
    end = frames[-1]
    detail = ""
    if isinstance(value, FileNotFoundError) and value.filename:
        detail = Path(value.filename).name
    elif isinstance(value, ImportError):
        detail = value.name or ""
    elif isinstance(value, KeyError):
        detail = str(value.args[0])
    elif isinstance(value, (TypeError, AttributeError)):
        match = re.search(r"(?:keyword argument|attribute) '(\w+)'", str(value))
        if match:
            detail = match[1]
    if not re.fullmatch(r"[\w.-]{0,65}", detail):
        detail = ""
    return f"{kind.__name__} {test.lineno} {Path(end.filename).name}:{end.lineno} {detail}".strip()


class Record(unittest.TestResult):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.issues = []

    def startTest(self, test):
        super().startTest(test)
        self.ids.append(test.id())

    def addError(self, test, err):
        self.issues.append(["error", test.id(), evidence(err)])
        super().addError(test, err)

    def addFailure(self, test, err):
        self.issues.append(["failure", test.id(), evidence(err)])
        super().addFailure(test, err)

    def addSubTest(self, test, subtest, err):
        if err:
            status = "failure" if issubclass(err[0], test.failureException) else "error"
            self.issues.append([status, subtest.id(), evidence(err)])
        super().addSubTest(test, subtest, err)

    def addSkip(self, test, reason):
        self.issues.append(
            [
                "skip",
                test.id(),
                "missing saved evidence"
                if "saved evidence folder" in reason
                else "other skip",
            ]
        )
        super().addSkip(test, reason)


def guard(event, args):
    if event in {
        "socket.connect",
        "socket.bind",
        "socket.getaddrinfo",
        "socket.sendto",
        "subprocess.Popen",
        "os.system",
        "os.startfile",
        "os.spawn",
    }:
        raise PermissionError("external operation denied")
    paths = []
    if event == "sqlite3.connect" and str(args[0]) != ":memory:":
        from urllib.parse import unquote, urlsplit

        name = str(args[0])
        if name.startswith("file:"):
            name = unquote(urlsplit(name).path)
            if name.startswith("/") and name[2:3] == ":":
                name = name[1:]
        paths = [name]
    if event == "open":
        if isinstance(args[0], int):
            return
        if Path(args[0]).name.lower() in {"phone.key", "auth.json", ".env"}:
            raise PermissionError("private file")
        if args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
            paths = args[:1]
    if event in {
        "os.remove",
        "os.rmdir",
        "os.mkdir",
        "os.chmod",
        "os.truncate",
        "os.utime",
    }:
        paths = args[:1]
    if event in {"os.rename", "os.link", "os.symlink"}:
        paths = args[:2]
    for p in paths:
        if not isinstance(p, int) and not Path(os.fsdecode(p)).resolve().is_relative_to(
            WORK
        ):
            raise PermissionError("write outside scratch")


class WatchedIssues(list):
    """Request unittest fail-fast only on the first unapproved occurrence."""

    def __init__(self, result, allowed):
        from collections import Counter

        super().__init__()
        self.result = result
        self.remaining = Counter(map(tuple, allowed))

    def append(self, row):
        super().append(row)
        key = tuple(row)
        self.remaining[key] -= 1
        if self.remaining[key] < 0:
            print("NEW legacy outcome", *row, file=sys.__stderr__, flush=True)
            self.result.stop()


def child():
    sys.path.insert(0, str(Path.cwd()))
    sys.addaudithook(guard)
    with (
        contextlib.redirect_stdout(io.StringIO()),
        contextlib.redirect_stderr(io.StringIO()),
    ):
        from review_test_support import reset_governor

        reset_governor()
        from jarvis_memory.store import Store
        from verify_memory import VALUE, TITLE

        # Start with empty local ledgers for tests that snapshot and restore them.
        from telegram_lab import owner_state

        revenue = Path.cwd() / "revenue_lab"
        revenue.mkdir()
        for name, value in {
            "owner-facts.json": owner_state.load(),
            "sprint-ugc-2026-09-14.json": {},
            "pipeline.json": {},
        }.items():
            with (revenue / name).open("x", encoding="utf8") as fixture:
                json.dump(value, fixture)

        store = Store()
        store.initialize()
        source = store.add_source(
            "Synthetic persistence fixture", "local:verify_memory.py"
        )
        store.add(
            memory_type="SYSTEM_TEST",
            title=TITLE,
            content=VALUE,
            confidence="verified",
            source_ids=[source],
        )
        suite = unittest.defaultTestLoader.discover("tests")
        expected = suite.countTestCases()
        result = Record()
        result.issues = WatchedIssues(result, json.load(sys.stdin))
        suite.run(result)
    if (
        not expected
        or result.testsRun != expected
        or result.expectedFailures
        or result.unexpectedSuccesses
        or len(result.issues)
        != len(result.errors) + len(result.failures) + len(result.skipped)
    ):
        raise RuntimeError("incomplete discovery or untracked outcome")
    report = dict(ids=sorted(result.ids), issues=sorted(result.issues))
    with (WORK / "report.json").open("x", encoding="utf8") as f:
        json.dump(report, f)
    return 0


def measure(dest, label, allowed):
    env = {
        k: os.environ[k]
        for k in ("SYSTEMROOT", "PATH", "WINDIR", "COMSPEC")
        if k in os.environ
    }
    env.update(
        dict.fromkeys(
            ("TEMP", "TMP", "USERPROFILE", "HOME", "APPDATA", "LOCALAPPDATA"),
            str(dest.parent),
        )
    )
    print(label, dest.parent.name, flush=True)
    subprocess.run(
        [sys.executable, "-I", "-B", __file__, "--child"],
        cwd=dest,
        env=env,
        input=json.dumps(list(allowed.elements())).encode("ascii"),
        timeout=300,
        check=True,
    )
    return json.loads((dest.parent / "report.json").read_text(encoding="utf8"))


def gate():
    from isolated_test_copy import build, patch
    from legacy_baseline import DOCUMENT, read_baseline, check
    from hashlib import sha256

    def fingerprint(root):
        return {
            p.relative_to(root): sha256(p.read_bytes()).digest()
            for p in root.rglob("*")
            if p.is_file()
        }

    digest, known = read_baseline(DOCUMENT.read_text(encoding="utf8"))
    control = build()
    candidate = build()
    if fingerprint(control) != fingerprint(candidate):
        raise RuntimeError("source copies differ before patch")
    patch(candidate)
    original = measure(control, "control", known)
    matched = check("control", original, digest, known)
    updated = measure(candidate, "candidate", matched)
    check("candidate vs frozen", updated, digest, known)
    check("candidate vs control", updated, digest, matched)
    for issue in updated["issues"]:
        print("KNOWN", *issue)


if __name__ == "__main__":
    if sys.argv[1:] == ["--child"]:
        WORK = Path.cwd().parent.resolve()
        if (
            not (WORK / "dev/.isolated-review").is_file()
            or WORK != Path(tempfile.gettempdir()).resolve()
            or not WORK.name.startswith("jarvis-stage0-")
        ):
            raise RuntimeError("wrong test root")
        sys.exit(child())
    gate()
