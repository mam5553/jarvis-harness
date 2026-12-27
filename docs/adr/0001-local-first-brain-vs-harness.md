# ADR-0001: Local-First Separation of Swappable Brain vs. Deterministic Harness

- **Status:** Accepted
- **Date:** 2026-12-27

## Context

Early agent prototypes frequently embed prompt templates, tool execution, state persistence, and safety rules inside a single model-centric loop. That coupling creates two structural failures:

1. **Model lock-in and cost drift:** Switching between local 8B models, larger open-weights models, or optional cloud backends requires rewriting operational logic.
2. **Probabilistic safety:** Relying on system prompts to prevent secret leakage, unauthorized commands, or state corruption fails under prompt injection or model hallucination.

## Decision

Jarvis strictly separates the **brain** (swappable local Ollama inference) from the **harness** (`hub/command_center.py`, `hub/security/`, `hub/runtime.py`, `hub/storage/`):

- **Local-first by default:** All core orchestration, memory retrieval, briefing, and drafting run against local Ollama models with a single heavy-lease concurrency lock (`hub/resources.py`) to protect host thermal and memory stability.
- **Deterministic harness owns all authority:** Authentication, CSRF verification, privacy screening, injection filtering, tool execution, and atomic state persistence are implemented in deterministic Python code outside the model's control.
- **Model outputs are untrusted data:** Every model response passes through `clean_reply` and policy validators before reaching the UI or queuing an approval-gated action.

## Trade-offs

- **Pros:** Models can be upgraded or swapped without touching security invariants; safety properties are unit-testable with zero live LLM calls; offline operation works out of the box.
- **Cons:** Adding a new capability requires writing explicit Python contracts and JSON schemas (`schemas/`) rather than giving the model raw shell access.

## Consequences

- The entire 1,393+ Python test suite and 53 UI tests execute deterministically without live model calls or network dependencies.
- Hardware stability is preserved by serializing heavy local workloads instead of stacking parallel inference jobs.
