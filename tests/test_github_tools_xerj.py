"""Real-tool test for the Xerj local search wrapper."""

import subprocess

import pytest

from hub.github_tools import xerj_search


def test_resolve_binary_env_override_missing_path(monkeypatch):
    monkeypatch.setenv("JARVIS_XERJ_BIN", "C:/nowhere/does-not-exist/xerj.exe")
    assert xerj_search.resolve_binary() is None
    assert xerj_search.available() is False


def test_disabled_never_spawns_a_subprocess(monkeypatch, tmp_path):
    monkeypatch.setenv("JARVIS_XERJ", "0")

    def boom(*args, **kwargs):
        raise AssertionError("subprocess must not be spawned while disabled")

    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(subprocess, "run", boom)
    folder = tmp_path / "project"
    folder.mkdir()
    (folder / "a.txt").write_text("hello", encoding="utf-8")
    result = xerj_search.local_search(folder, "hello", data_dir=tmp_path / "xerj-data")
    assert result == {"ok": False, "reason": "disabled"}


def test_missing_binary_never_spawns_a_subprocess(monkeypatch, tmp_path):
    monkeypatch.delenv("JARVIS_XERJ", raising=False)
    monkeypatch.setenv("JARVIS_XERJ_BIN", "C:/nowhere/does-not-exist/xerj.exe")

    def boom(*args, **kwargs):
        raise AssertionError("subprocess must not be spawned with no binary")

    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(subprocess, "run", boom)
    folder = tmp_path / "project"
    folder.mkdir()
    (folder / "a.txt").write_text("hello", encoding="utf-8")
    with pytest.raises(xerj_search.XerjUnavailable):
        with xerj_search.XerjNode(tmp_path / "xerj-data"):
            pass


class _NeverDyingProcess:
    pid = 999999

    def wait(self, timeout=None):
        raise subprocess.TimeoutExpired(cmd="xerj", timeout=timeout)

    def poll(self):
        return None

    def terminate(self):
        pass

    def kill(self):
        pass


def test_terminate_failure_is_reported_not_swallowed():
    node = xerj_search.XerjNode.__new__(xerj_search.XerjNode)
    node.process = _NeverDyingProcess()
    node._stdout_file = None
    node._stderr_file = None
    assert node._terminate() is False
    assert isinstance(node.process, _NeverDyingProcess)
    node.process = _NeverDyingProcess()
    with pytest.raises(xerj_search.XerjUnavailable, match="terminate"):
        node.__exit__(None, None, None)


def test_data_dir_overlap_with_indexed_folder_is_refused(tmp_path):
    folder = tmp_path / "project"
    folder.mkdir()
    result = xerj_search.local_search(folder, "hello", data_dir=folder)
    assert result == {"ok": False, "reason": "data_dir_overlaps_indexed_folder"}


def test_real_autoindex_and_search_find_a_term(tmp_path):
    if xerj_search.resolve_binary() is None:
        pytest.skip("xerj binary genuinely unavailable on this machine")
    folder = tmp_path / "project"
    folder.mkdir()
    (folder / "notes.txt").write_text(
        "The quickbrownfoxjumps marker appears exactly once in this corpus.\n",
        encoding="utf-8",
    )
    data_dir = tmp_path / "xerj-data"
    result = xerj_search.local_search(folder, "quickbrownfoxjumps", data_dir=data_dir)
    assert result["ok"] is True, result
    assert "quickbrownfoxjumps" in str(result["result"]).lower()
    # Never touches the live jarvis-state / server data directory.
    assert "jarvis-state" not in str(data_dir)


def test_inherited_xerj_url_and_api_key_are_dropped_from_the_subprocess_env(
    monkeypatch,
):
    monkeypatch.setenv("XERJ_URL", "http://attacker.example.com:9999")
    monkeypatch.setenv("XERJ_API_KEY", "leaked-secret")
    env = xerj_search._xerj_env()
    assert "XERJ_URL" not in env
    assert "XERJ_API_KEY" not in env
    assert env["XERJ_NO_AUTOSTART"] == "1"


def test_real_search_query_that_looks_like_a_flag_is_treated_literally(tmp_path):
    """A query of ``--api-key``/``--url`` must not be consumed as that flag
    (which would swallow the following argument, e.g. our own --url) or
    fall through to an inherited XERJ_URL/XERJ_API_KEY."""
    if xerj_search.resolve_binary() is None:
        pytest.skip("xerj binary genuinely unavailable on this machine")
    folder = tmp_path / "project"
    folder.mkdir()
    (folder / "notes.txt").write_text(
        "nothing secret lives in this corpus\n", encoding="utf-8"
    )
    data_dir = tmp_path / "xerj-data"
    with xerj_search.XerjNode(data_dir) as node:
        indexed = xerj_search.autoindex(node, folder)
        assert indexed["ok"] is True, indexed
        for flag_like_query in ("--api-key", "--url"):
            result = xerj_search.search(node, flag_like_query, limit=1)
            # Still answered by our own loopback node (not swallowed/
            # redirected): a hijacked --url would fail to reach anything.
            assert result["ok"] is True, result
            assert result["query"] == flag_like_query


def test_real_search_limit_is_passed_to_the_binary_as_dash_k(tmp_path):
    if xerj_search.resolve_binary() is None:
        pytest.skip("xerj binary genuinely unavailable on this machine")
    folder = tmp_path / "project"
    folder.mkdir()
    for i in range(10):
        (folder / f"doc{i}.txt").write_text(
            f"shared_marker_term appears in document {i}.\n", encoding="utf-8"
        )
    data_dir = tmp_path / "xerj-data"
    with xerj_search.XerjNode(data_dir) as node:
        indexed = xerj_search.autoindex(node, folder)
        assert indexed["ok"] is True, indexed
        result = xerj_search.search(node, "shared_marker_term", limit=1)
        assert result["ok"] is True, result
        hits = result["result"]["hits"]["hits"]
        assert len(hits) == 1, result
