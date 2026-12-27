"""Real-tool test for the Mem0 memory-cleanup wrapper."""

import pytest

from hub.github_tools import mem0_cleanup
from hub.jarvis_memory import JarvisMemory


def test_disabled_is_a_documented_noop(monkeypatch, tmp_path):
    monkeypatch.setenv("JARVIS_MEM0", "0")
    memory = JarvisMemory(tmp_path)
    before = (
        (tmp_path / "memory.json").read_text(encoding="utf-8")
        if (tmp_path / "memory.json").exists()
        else None
    )
    result = mem0_cleanup.suggest_cleanup(memory, tmp_path)
    assert result == {"ok": False, "reason": "disabled"}
    assert mem0_cleanup.available() is False
    after = (
        (tmp_path / "memory.json").read_text(encoding="utf-8")
        if (tmp_path / "memory.json").exists()
        else None
    )
    assert before == after


def test_missing_package_is_a_documented_noop(monkeypatch, tmp_path):
    monkeypatch.delenv("JARVIS_MEM0", raising=False)
    monkeypatch.setattr(mem0_cleanup, "mem0_importable", lambda: False)
    memory = JarvisMemory(tmp_path)
    memory.add("Prefer short answers", "preference")
    before = (tmp_path / "memory.json").read_text(encoding="utf-8")
    result = mem0_cleanup.suggest_cleanup(memory, tmp_path)
    assert result == {"ok": False, "reason": "mem0_or_ollama_unavailable"}
    assert not (tmp_path / "mem0").exists()
    after = (tmp_path / "memory.json").read_text(encoding="utf-8")
    assert before == after


def test_no_local_embedding_model_is_a_documented_noop(monkeypatch, tmp_path):
    monkeypatch.delenv("JARVIS_MEM0", raising=False)
    monkeypatch.setattr(
        mem0_cleanup, "_list_ollama_models", lambda timeout=1.5: ["qwen3:8b"]
    )
    memory = JarvisMemory(tmp_path)
    assert mem0_cleanup.available() is False
    result = mem0_cleanup.suggest_cleanup(memory, tmp_path)
    assert result == {"ok": False, "reason": "mem0_or_ollama_unavailable"}


def test_real_mem0_suggests_similar_facts_without_touching_memory_json(tmp_path):
    if not mem0_cleanup.available():
        pytest.skip("mem0/local Ollama with an embedding model genuinely unavailable")
    memory = JarvisMemory(tmp_path)
    memory.add("Owner prefers short, concise answers over long ones", "preference")
    memory.add(
        "Owner prefers short, concise replies instead of long ones", "preference"
    )
    memory.add("Wave 1 is the current focus", "project")
    before = (tmp_path / "memory.json").read_text(encoding="utf-8")

    result = mem0_cleanup.suggest_cleanup(memory, tmp_path)

    after = (tmp_path / "memory.json").read_text(encoding="utf-8")
    assert before == after, "mem0_cleanup must never modify memory.json"
    assert result["ok"] is True, result
    assert result["fact_count"] == 3
    facts = memory.snapshot()["learned_facts"]
    expected = {fact["id"] for fact in facts if fact["category"] == "preference"}
    assert len(expected) == 2
    assert expected in [set(item["fact_ids"]) for item in result["suggestions"]], result
    mem0_dir = tmp_path / "mem0"
    assert mem0_dir.is_dir()
    home_mem0 = __import__("pathlib").Path.home() / ".mem0"
    # Mem0's own store must land beside Jarvis's state, never under ~/.mem0.
    for path in mem0_dir.rglob("*"):
        assert home_mem0 not in path.parents

    # Re-running against the same real vector store must keep one row per fact.
    repeated = mem0_cleanup.suggest_cleanup(memory, tmp_path)
    assert repeated["ok"] is True, repeated
    assert expected in [set(item["fact_ids"]) for item in repeated["suggestions"]]
    assert (tmp_path / "memory.json").read_text(encoding="utf-8") == before
    index = mem0_cleanup.build_memory(tmp_path)
    assert index is not None
    try:
        entries = index.get_all(filters={"user_id": "jarvis_owner"}, top_k=20)[
            "results"
        ]
        assert len(entries) == 3
        assert {entry["metadata"]["fact_id"] for entry in entries} == {
            fact["id"] for fact in facts
        }
    finally:
        index.vector_store.client.close()


def test_missing_memory_snapshot_is_read_only(tmp_path):
    memory = JarvisMemory(tmp_path)
    with pytest.raises(FileNotFoundError):
        memory.snapshot(read_only=True)
    assert not memory.path.exists()
