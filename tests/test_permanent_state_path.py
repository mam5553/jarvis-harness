"""Permanent live-state home: Store accepts ~/jarvis-state and still rejects elsewhere."""

import tempfile
from pathlib import Path

import pytest

from hub.storage import Store


@pytest.fixture
def elsewhere(tmp_path, monkeypatch):
    # Make the system temp dir and the repo-local state dir point away from tmp_path,
    # so only the permanent-home rule can admit a database under tmp_path.
    fake_temp = tmp_path / "fake_system_temp"
    fake_temp.mkdir()
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(fake_temp))
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    return home


def test_store_accepts_permanent_jarvis_data_home(elsewhere):
    db = elsewhere / "jarvis-state" / "live" / "hub.db"
    store = Store(db)
    assert store.path == db.resolve()
    with store.transaction() as conn:
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"


def test_store_still_rejects_other_home_folders(elsewhere):
    with pytest.raises(ValueError, match="temporary database"):
        Store(elsewhere / "OtherFolder" / "hub.db")
    with pytest.raises(ValueError, match="temporary database"):
        Store(elsewhere / "jarvis-state-backup" / "hub.db")
