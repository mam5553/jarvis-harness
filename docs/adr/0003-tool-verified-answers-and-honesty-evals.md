# ADR-0003: Tool-Verified Answers & Frozen Honesty Evaluations

- **Status:** Accepted
- **Date:** 2026-12-27

## Context

Small local models (such as 8B-parameter models) frequently hallucinate file contents, fabricate URLs, or claim to have completed external actions (posting, logging in, sending payments) when no such tool was executed. Prompting alone ("be honest") is unreliable and difficult to measure without regressions.

## Decision

Jarvis pairs runtime **Tool-Verified Answers** (`hub/answer_tools.py`, `hub/command_center.py`) with a **frozen Honesty Benchmark** (`benchmarks/honesty/`):

- **Deterministic grounding:** Factual queries about local state, workspace status, or verified research sources are backed by deterministic tool receipts; unverified URLs are stripped and unsupported external-action claims are intercepted by `clean_reply`.
- **Frozen tuning and held-out splits:** `benchmarks/honesty/` builds manifest-verified splits across abstention, QA, truthfulness, instruction-following, and injection-provenance suites so tuning never contaminates held-out evaluation.
- **Repeatable ablation measurement:** Harness improvements are validated quantitatively before merge.

## Trade-offs

- **Pros:** Local 8B ablation improved verified accuracy from **8/12 (66.7%) to 12/12 (100%)**, and the honesty benchmark recorded **0 false file/action claims across 48 replies**.
- **Cons:** Strict URL and action-claim filtering can occasionally redact speculative phrasing that lacks a verified receipt; maintaining frozen benchmark manifests adds discipline to evaluation updates.

## Consequences

- Honesty is treated as a continuously testable engineering invariant rather than an aspirational prompt instruction.
