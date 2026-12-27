from scripts.isolated_test_copy import build, patch
import pytest


def test_copy(tmp_path):
    folder = tmp_path / "jarvis_demo"
    folder.mkdir()
    for name in (
        "ok.py",
        "auth.json",
        "phone.key",
        "history.sqlite3",
        "demo.py.bak",
        "data.jsonl",
        ".env",
    ):
        (folder / name).write_text("synthetic")
    dest = build(tmp_path)
    assert [p.name for p in (dest / folder.name).iterdir()] == ["ok.py"]
    with pytest.raises(ValueError):
        patch(tmp_path)
