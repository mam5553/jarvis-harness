"""Manually invoked maintenance jobs; no scheduler or model calls."""

from datetime import datetime
import ctypes
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from hub.orchestrator.schemas import digest, encode, parse
from hub.security.approvals import Action, ApprovalDenied


def docker_available():
    binary = shutil.which("docker")
    if not binary:
        return False
    host = (
        "npipe:////./pipe/docker_engine"
        if os.name == "nt"
        else "unix:///var/run/docker.sock"
    )
    return (
        subprocess.run(
            [binary, "--host", host, "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            timeout=10,
            check=False,
        ).returncode
        == 0
    )


def required_drive(path):
    if os.name != "nt" or not path.is_dir():
        return False
    label = ctypes.create_unicode_buffer(261)
    return (
        bool(
            ctypes.windll.kernel32.GetVolumeInformationW(
                str(path.anchor), label, len(label), None, None, None, None, 0
            )
        )
        and label.value == "JARVIS_DATA"
    )


class HealthCheck:
    def __init__(
        self,
        briefing,
        drive,
        heartbeats,
        *,
        min_free_bytes=5 * 1024**3,
        docker=docker_available,
        drive_check=required_drive,
    ):
        self.briefing = briefing
        self.drive = Path(drive)
        self.heartbeats = heartbeats
        self.min_free_bytes = min_free_bytes
        self.docker = docker
        self.drive_check = drive_check

    def request(self, day):
        payload = {"day": day.isoformat(), "time": "02:30"}
        action = self.briefing.new_action("health_check", "maintenance", payload)
        self.briefing.queue(action, payload)
        return action.id

    def run(self, ident, now=None):
        now = now or datetime.now()
        if (now.hour, now.minute) != (2, 30):
            raise ApprovalDenied("health check runs only at 02:30 local time")
        briefing = self.briefing
        briefing.hub.gateway.checkpoint()
        day = now.date().isoformat()
        with briefing.store.transaction() as db:
            row = db.execute(
                "SELECT * FROM approval_queue WHERE id=?", (ident,)
            ).fetchone()
            if not row:
                raise ApprovalDenied("health check approval required")
            action = Action(**parse(row["action"]))
            if action.tool != "health_check" or action.payload_hash != digest(
                {"day": day, "time": "02:30"}
            ):
                raise ApprovalDenied("health check approval mismatch")
            if db.execute(
                "SELECT 1 FROM health_failures WHERE day=?", (day,)
            ).fetchone():
                raise ApprovalDenied("health check already attempted")
            briefing.approvals.consume(db, action)
            # Persist an interruption marker before the checks begin.
            db.execute(
                "INSERT INTO health_failures VALUES(?,?)",
                (day, encode(["Health check interrupted"])),
            )

        def sqlite_ok():
            with briefing.store.transaction() as db:
                return [r[0] for r in db.execute("PRAGMA quick_check")] == ["ok"]

        checks = {
            "Adapter heartbeats unavailable or stale": lambda: bool(self.heartbeats)
            and all(
                0 <= now.timestamp() - stamp <= 300
                for stamp in self.heartbeats.values()
            ),
            "Docker unavailable": self.docker,
            "Free disk space below threshold or unavailable": lambda: shutil.disk_usage(
                self.drive
            ).free
            >= self.min_free_bytes,
            "Required JARVIS_DATA drive unavailable": lambda: self.drive_check(
                self.drive
            ),
            "SQLite health check failed": sqlite_ok,
        }
        failures = []
        for warning, check in checks.items():
            try:
                if not check():
                    failures.append(warning)
            except Exception:
                failures.append(warning)
        with briefing.store.transaction() as db:
            db.execute(
                "UPDATE health_failures SET failures=? WHERE day=?",
                (encode(failures), day),
            )


class OfflineSandboxEvaluator:
    """Verify trusted Python edits in a disposable, credential-free source copy."""

    checks = (
        "tests/test_stage1a.py",
        "tests/test_stage1b1.py",
        "evals/security/test_default_deny.py",
        "tests/test_stage1b2.py::test_weekly_optimizer_individual_approval",
    )

    def __call__(self, candidate):
        from scripts.verify_git_contents import ALLOWED, validate

        root = Path(__file__).resolve().parents[1]
        sources = {
            name for name in ALLOWED if name.startswith("hub/") and name.endswith(".py")
        }
        fixtures = {
            "config/jarvis.toml",
            "pyproject.toml",
            "tests/conftest.py",
            "scripts/run_legacy_tests.py",
            "tests/test_stage1b2.py",
            "tests/test_stage1a.py",
            "tests/test_stage1b1.py",
            "evals/__init__.py",
            "evals/runner.py",
            "evals/fixtures/synthetic_inputs.json",
            "evals/security/test_default_deny.py",
        }
        receipt = {"candidate_hash": digest(candidate), "passed": False, "checks": []}
        try:
            with tempfile.TemporaryDirectory(prefix="jarvis-optimizer-") as folder:
                scratch = Path(folder).resolve()
                for name in sources | fixtures:
                    source = root / name
                    if source.resolve() != source or not source.is_file():
                        raise ValueError("unsafe sandbox source")
                    data = source.read_bytes()
                    validate(name, data)
                    if name in sources:
                        # Normalize CRLF checkouts to LF in scratch for deterministic git apply.
                        data = data.replace(b"\r\n", b"\n")
                    target = scratch / name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(data)
                env = {
                    key: os.environ[key]
                    for key in ("SYSTEMROOT", "WINDIR")
                    if key in os.environ
                }
                env.update(
                    TEMP=folder,
                    TMP=folder,
                    HOME=folder,
                    USERPROFILE=folder,
                    PYTEST_DISABLE_PLUGIN_AUTOLOAD="1",
                    GIT_CONFIG_NOSYSTEM="1",
                    GIT_CONFIG_GLOBAL=os.devnull,
                )
                git = shutil.which("git")
                if git is None:
                    raise RuntimeError("offline patch tool unavailable")
                patch = candidate["diff"].replace("\r\n", "\n").encode("utf8")

                def apply(*args):
                    return subprocess.run(
                        [git, "apply", "--no-index", *args, "-"],
                        input=patch,
                        cwd=scratch,
                        env=env,
                        capture_output=True,
                        check=True,
                        timeout=15,
                    ).stdout

                # Only textual edits of existing allowlisted Python source are permitted.
                entries = apply("--numstat", "-z").split(b"\0")[:-1]
                if not entries or apply("--summary"):
                    raise ValueError("unsupported patch")
                for entry in entries:
                    added, removed, name = entry.decode("utf8").split("\t")
                    if (
                        not added.isdecimal()
                        or not removed.isdecimal()
                        or name not in sources
                    ):
                        raise ValueError("patch outside sandbox source")
                apply("--check")
                apply()
                for name in sources:
                    validate(name, (scratch / name).read_bytes())
                # Reuse the existing trusted-code I/O guard before loading candidate code.
                runner = """
import sys
import os
from pathlib import Path
import pytest
sys.path.insert(0, str(Path.cwd()))
from scripts import run_legacy_tests
run_legacy_tests.WORK = Path.cwd()
read_roots = [Path.cwd(), Path(sys.prefix).resolve(), Path(sys.base_prefix).resolve()]
violations = []
def guard(event, args):
    try:
        run_legacy_tests.guard(event, args)
        if event == "open" and not isinstance(args[0], int) and os.fsdecode(args[0]) != os.devnull:
            path = Path(os.fsdecode(args[0])).resolve()
            if not any(path.is_relative_to(root) for root in read_roots):
                raise PermissionError("read outside sandbox")
    except PermissionError:
        violations.append(True)
        raise
sys.addaudithook(guard)
status = pytest.main(sys.argv[1:])
sys.exit(1 if violations else status)
"""
                subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-B",
                        "-c",
                        runner,
                        "-x",
                        "--tb=short",
                        "-q",
                        "-p",
                        "no:logging",
                        "--basetemp",
                        str(scratch / "test-state"),
                        *self.checks,
                    ],
                    cwd=scratch,
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=True,
                    timeout=120,
                )
            receipt.update(passed=True, checks=["git apply --check", *self.checks])
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            pass
        return receipt


class SandboxOptimizer:
    """Trusted offline evaluator receives candidate diffs, never a production editor."""

    def __init__(self, briefing, evaluator=None):
        self.briefing = briefing
        self.evaluator = OfflineSandboxEvaluator() if evaluator is None else evaluator

    def propose(self, authority, candidates, now=None):
        self.briefing.approvals.require_owner(authority)
        self.briefing.hub.gateway.checkpoint()
        now = now or datetime.now()
        if now.weekday() != 6:
            raise ValueError("sandbox optimizer runs on Sunday")
        week = now.date().isoformat()
        queued = []
        # Candidates must come from the trusted isolated host.
        for candidate in candidates:
            if len(queued) == 3:
                break
            if set(candidate) != {"diff", "rollback"} or any(
                type(candidate[k]) is not str or not candidate[k].strip()
                for k in candidate
            ):
                raise ValueError("diff and rollback required")
            self.briefing.hub.gateway.ensure_secret_free(candidate)
            evidence = self.evaluator(dict(candidate))
            if (
                type(evidence) is not dict
                or evidence.get("passed") is not True
                or evidence.get("candidate_hash") != digest(candidate)
                or not isinstance(evidence.get("checks"), list)
                or not evidence["checks"]
                or any(
                    type(check) is not str or not check.strip()
                    for check in evidence["checks"]
                )
            ):
                continue
            payload = {**candidate, "evidence": evidence, "week": week}
            action = self.briefing.new_action("sandbox_diff", "destructive", payload)
            self.briefing.hub.gateway.ensure_secret_free(payload)
            with self.briefing.store.transaction() as db:
                existing = [
                    parse(row[0])
                    for row in db.execute("SELECT payload FROM approval_queue")
                ]
                weekly = [item for item in existing if item.get("week") == week]
                if len(weekly) >= 3:
                    break
                if any(item.get("diff") == candidate["diff"] for item in weekly):
                    continue
                from dataclasses import asdict

                db.execute(
                    "INSERT INTO approval_queue(id,action,payload) VALUES(?,?,?)",
                    (action.id, encode(asdict(action)), encode(payload)),
                )
            queued.append(action.id)
        return queued
