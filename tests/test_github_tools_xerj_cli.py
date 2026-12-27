"""CLI wiring test for scripts/github_tools_xerj_search.py ( problem 5).

Real-tool behaviour is already covered by tests/test_github_tools_xerj.py;
this only proves the CLI parses args and reports the library's real
(off-switch) result, with no subprocess spawned.
"""

import json
import subprocess

import pytest

from hub.github_tools import xerj_search
from scripts.github_tools_xerj_search import main


def test_cli_disabled_never_spawns_a_subprocess(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("JARVIS_XERJ", "0")

    def boom(*args, **kwargs):
        raise AssertionError("subprocess must not be spawned while disabled")

    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(subprocess, "run", boom)
    folder = tmp_path / "project"
    folder.mkdir()

    code = main([str(folder), "hello", "--data-dir", str(tmp_path / "xerj-data")])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload == {"ok": False, "reason": "disabled"}


def test_cli_reports_real_local_search_result(tmp_path, capsys):
    if xerj_search.resolve_binary() is None:
        pytest.skip("xerj binary genuinely unavailable on this machine")
    folder = tmp_path / "project"
    folder.mkdir()
    (folder / "notes.txt").write_text(
        "the quickbrownfoxjumps marker appears once\n", encoding="utf-8"
    )

    code = main(
        [str(folder), "quickbrownfoxjumps", "--data-dir", str(tmp_path / "xerj-data")]
    )
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["ok"] is True
