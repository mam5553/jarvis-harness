"""Memory cleanup/merge suggestions using the vendored Mem0, beside Jarvis's
own memory.

Reads ``JarvisMemory.snapshot()`` read-only and writes only Mem0's own store
(under ``<state_dir>/mem0``); never deletes, edits or migrates
``memory.json``. Local Ollama + local vector store only — no paid APIs, no
keys. Off switch ``JARVIS_MEM0=0``. Missing package, unreachable Ollama, or
no already-pulled embedding model makes every function a documented no-op.
"""

import importlib.util
import json
import os
from pathlib import Path
import sys
from urllib.request import urlopen

_OFF_VALUES = {"0", "false", "no", "off"}
_OLLAMA_URL = "http://127.0.0.1:11434"


def _env_off(name):
    return os.environ.get(name, "").strip().lower() in _OFF_VALUES


def enabled():
    return not _env_off("JARVIS_MEM0")


def _harden_environment(state_dir):
    # Must happen before the first `import mem0` anywhere in the process:
    # mem0.memory.telemetry constructs a PostHog client at import time, and
    # mem0.memory.setup (imported by both memory.main and memory.telemetry)
    # resolves MEM0_DIR and creates the directory at import time too.
    # Force (never setdefault): a pre-existing MEM0_TELEMETRY=True or a
    # MEM0_DIR pointed elsewhere in the parent process's environment must
    # not win over Jarvis's own local-only, no-telemetry policy.
    os.environ["MEM0_TELEMETRY"] = "False"
    os.environ["MEM0_DIR"] = str(Path(state_dir) / "mem0")


def _mem0_dir_already_bound_elsewhere(state_dir):
    """True if ``mem0`` (or any of its submodules) was already imported in
    this process — by other code, before this call — with a ``mem0_dir``
    that does not match ``state_dir``. ``mem0.memory.setup`` computes
    ``mem0_dir`` once, from whatever ``MEM0_DIR`` was set at its own first
    import, and later modules bind a copy of that value at *their* import
    time (``from mem0.memory.setup import mem0_dir``); forcing the env var
    here cannot retouch a binding that already happened. Treating that case
    as unavailable, instead of calling into mem0 and trusting its already-
    resolved directory, is what keeps a write from landing outside the
    state dir (e.g. ``%USERPROFILE%\\.mem0``)."""
    setup = sys.modules.get("mem0.memory.setup")
    if setup is None:
        return False
    return Path(setup.mem0_dir).resolve() != (Path(state_dir) / "mem0").resolve()


def _list_ollama_models(timeout=1.5):
    try:
        with urlopen(f"{_OLLAMA_URL}/api/tags", timeout=timeout) as response:
            return [item["name"] for item in json.load(response)["models"]]
    except Exception:
        return []


def _pick_embedding_model(models):
    return next((name for name in models if "embed" in name.lower()), None)


def _pick_llm_model(models, embedding_model):
    return next((name for name in models if name != embedding_model), embedding_model)


def _probe_embedding_dims(embedding_model, timeout=5.0):
    """Embed one short probe string with the local Ollama client and return
    the actual vector dimension, so the qdrant collection is created with a
    matching size (e.g. nomic-embed-text is 768, not mem0's 1536 default).
    Never raises; returns None if the probe fails."""
    try:
        import ollama

        with ollama.Client(host=_OLLAMA_URL, timeout=timeout) as client:
            response = client.embed(model=embedding_model, input="dimension probe")
        vector = response.embeddings[0] if response.embeddings else None
        return len(vector) if vector else None
    except Exception:
        return None


def mem0_importable():
    return importlib.util.find_spec("mem0") is not None


def available():
    if not enabled() or not mem0_importable():
        return False
    return _pick_embedding_model(_list_ollama_models()) is not None


def build_memory(state_dir):
    """Construct a Mem0 ``Memory`` pointed entirely at local Ollama + a local
    vector store beside Jarvis's state. Returns ``None`` (never raises) when
    unavailable."""
    if not enabled() or not mem0_importable():
        return None
    if _mem0_dir_already_bound_elsewhere(state_dir):
        return None
    models = _list_ollama_models()
    embedding_model = _pick_embedding_model(models)
    if embedding_model is None:
        return None
    llm_model = _pick_llm_model(models, embedding_model)
    embedding_dims = _probe_embedding_dims(embedding_model)
    if embedding_dims is None:
        return None
    _harden_environment(state_dir)
    try:
        from mem0 import Memory

        mem0_dir = Path(state_dir) / "mem0"
        mem0_dir.mkdir(parents=True, exist_ok=True)
        config = {
            "llm": {
                "provider": "ollama",
                "config": {"model": llm_model, "ollama_base_url": _OLLAMA_URL},
            },
            "embedder": {
                "provider": "ollama",
                "config": {
                    "model": embedding_model,
                    "ollama_base_url": _OLLAMA_URL,
                    "embedding_dims": embedding_dims,
                },
            },
            "vector_store": {
                "provider": "qdrant",
                "config": {
                    "collection_name": "jarvis_github_tools_mem0",
                    "path": str(mem0_dir / "qdrant"),
                    "embedding_model_dims": embedding_dims,
                },
            },
            "history_db_path": str(mem0_dir / "history.db"),
        }
        return Memory.from_config(config)
    except Exception:
        return None


_SIMILARITY_THRESHOLD = 0.7


def _existing_mem0_entries(memory, user_id):
    """Index Mem0 entries by fact ID and remove old auxiliary duplicates."""
    results = memory.get_all(filters={"user_id": user_id}, top_k=200)["results"]
    if len(results) >= 200:
        raise ValueError("Mem0 index exceeds cleanup listing limit")
    entries = {}
    for item in results:
        metadata = item.get("metadata") or {}
        fact_id = metadata.get("fact_id")
        if fact_id in entries:
            memory.delete(item["id"])
        elif fact_id:
            entries[fact_id] = {
                "memory_id": item["id"],
                "text": item.get("memory"),
                "category": metadata.get("category"),
            }
    return entries


def _sync_facts(memory, facts, user_id):
    """Make Mem0's own store match ``facts`` exactly, keyed by fact id:
    delete entries for facts no longer in Jarvis memory, update ones whose
    text changed, and add only the ones genuinely new. Without this, every
    run would re-``add()`` every fact (Mem0's ``infer=False`` always
    creates a fresh entry rather than matching an existing one),
    accumulating duplicates forever and letting stale, deleted facts keep
    showing up in suggestions."""
    existing = _existing_mem0_entries(memory, user_id)
    current_ids = {fact["id"] for fact in facts}
    for fact_id, entry in existing.items():
        if fact_id not in current_ids:
            memory.delete(entry["memory_id"])
    for fact in facts:
        entry = existing.get(fact["id"])
        metadata = {"fact_id": fact["id"], "category": fact["category"]}
        if entry is None:
            memory.add(fact["text"], user_id=user_id, metadata=metadata, infer=False)
        elif entry["text"] != fact["text"] or entry["category"] != fact["category"]:
            memory.update(entry["memory_id"], text=fact["text"], metadata=metadata)


def suggest_cleanup(
    jarvis_memory, state_dir, *, user_id="jarvis_owner", threshold=_SIMILARITY_THRESHOLD
):
    """Read-only over ``jarvis_memory``; writes only Mem0's own store.

    Syncs Mem0's own store to the current learned facts by fact id (see
    ``_sync_facts``), then uses Mem0's own semantic ``search()`` to find
    near-duplicate/related facts and suggests merging them, restricted to
    facts that still currently exist. Returns
    ``{"ok": True, "suggestions": [...]}`` or
    ``{"ok": False, "reason": ...}``. Never raises, never touches
    ``memory.json`` — and never creates it: ``JarvisMemory.snapshot()``
    would create a fresh, empty ``memory.json`` in its default mode, so
    the read-only snapshot mode reports a missing file instead.
    """
    if not enabled():
        return {"ok": False, "reason": "disabled"}
    memory = build_memory(state_dir)
    if memory is None:
        return {"ok": False, "reason": "mem0_or_ollama_unavailable"}
    try:
        try:
            facts = jarvis_memory.snapshot(read_only=True)["learned_facts"]
        except FileNotFoundError:
            return {"ok": False, "reason": "memory_file_missing"}
        current_ids = {fact["id"] for fact in facts}
        _sync_facts(memory, facts, user_id)
        pairs = set()
        for fact in facts:
            found = memory.search(
                fact["text"], filters={"user_id": user_id}, top_k=5, threshold=threshold
            )
            for hit in found.get("results", []):
                other_id = (hit.get("metadata") or {}).get("fact_id")
                if other_id and other_id != fact["id"] and other_id in current_ids:
                    pairs.add(frozenset((fact["id"], other_id)))
        suggestions = [
            {"fact_ids": sorted(pair), "reason": "semantic_similarity"}
            for pair in pairs
        ]
        return {"ok": True, "suggestions": suggestions, "fact_count": len(facts)}
    except Exception as exc:
        return {"ok": False, "reason": f"mem0_error:{type(exc).__name__}"}
    finally:
        # The embedded local qdrant client otherwise leaks until
        # "Exception ignored in QdrantClient.__del__" at interpreter shutdown.
        vector_store = getattr(memory, "vector_store", None)
        client = getattr(vector_store, "client", None)
        if client is not None:
            try:
                client.close()
            except Exception:
                pass
