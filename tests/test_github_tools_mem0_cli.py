"""CLI wiring test for scripts/github_tools_mem0_cleanup.py ( problem 5).

Real-tool behaviour is already covered by tests/test_github_tools_mem0.py;
this only proves the CLI parses args and reports the library's real
(off-switch) result without touching memory.json.
"""

import json

from scripts.github_tools_mem0_cleanup import main


def test_cli_disabled_is_a_documented_noop(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("JARVIS_MEM0", "0")

    code = main(["--state-dir", str(tmp_path)])

    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload == {"ok": False, "reason": "disabled"}
    assert not (tmp_path / "mem0").exists()
