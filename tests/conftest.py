from pathlib import Path
import pytest


def pytest_sessionfinish(session, exitstatus):
    # Optional vendored tools may skip when they are genuinely not installed.
    # Unexpected xfails still fail the session.
    reporter = session.config.pluginmanager.get_plugin("terminalreporter")
    allowed_skip_reasons = (
        "ffmpeg-skill scripts or ffmpeg genuinely unavailable",
        "could not import 'headroom'",
        "mem0/local Ollama with an embedding model genuinely unavailable",
        "xerj binary genuinely unavailable",
    )
    unexpected_skip = False
    if reporter:
        for report in reporter.stats.get("skipped", []):
            reason = ""
            if (
                isinstance(getattr(report, "longrepr", None), tuple)
                and len(report.longrepr) == 3
            ):
                reason = str(report.longrepr[2])
            if not any(allowed in reason for allowed in allowed_skip_reasons):
                unexpected_skip = True
                break
    if unexpected_skip or (
        reporter and any(reporter.stats.get(key) for key in ("xfailed", "xpassed"))
    ):
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


@pytest.fixture
def config_path():
    return Path("config/jarvis.example.toml")


@pytest.fixture(autouse=True)
def cloud_cli_allowlist_for_dispatch_tests(monkeypatch):
    # Cloud CLI dispatch is deny-by-default; tests that exercise dispatch opt in.
    # Tests of the default-deny behavior delete this variable explicitly.
    monkeypatch.setenv("JARVIS_CLOUD_CLI_ALLOWED", "grok,codex,gemini")
