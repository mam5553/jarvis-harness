# JARVIS roadmap

Local first, no extra spend. This is the design contract, not a list of enabled services. Work on one stage at a time. Before each local commit run npm test, review the diff, record failures and prove rollback. Stop after the stage for Owner to approve the next one. Production promotion is separate.

## 0. Audit and scaffold
Inventory the existing workforce, SQLite state, model routing, permissions, data stores and tests. Retain the live system unchanged. Restrict council fan-out to explicitly requested turns in an isolated candidate. Create a source-only Git baseline, documentation, example configuration, offline Compose skeleton, pytest and Vitest harnesses, linting, synthetic security evaluations and a pre-commit gate. Exclude credentials and private data from every copy. No optional integration may silently succeed.

## 1A. Orchestrator, sub-agent tiering, spec compiler, usage guard and SQLite queue
Use one orchestrator with interchangeable OpenAI-compatible and MCP slots configured together for models, memory, browser, desktop, firewall, voice, devices and revenue. Plan → delegate or call tool → observe → frontier verify → stop. Use validated JSON schemas for jobs, artifacts, tool calls, verification, approvals and receipts. Compact history without losing constraints, privacy labels or provenance. Halt for owner input on repeated failures, exhausted budgets or unavailable authorized paths.

Delegate reading, public research, deduplication, first drafts, code and media preparation to budgeted local Ollama or explicitly authorized no-extra-cost Gemini, Groq, OpenRouter :free or small-model workers. Bound steps, tokens and time per worker. Return compact artifacts or diffs. Send only permitted compact evidence to Claude, OpenAI/Codex or Grok for factual and logic verification. No routine council debate. A verifier cannot approve an action. No private Tier 1 data in cloud fallback. Keep unverified client work quarantined as degraded, visibly awaiting review, never released as verified.

Extend the existing SQLite task store, with LOCAL or CLOUD jobs, leases, idempotency, recovery and MAX_LOCAL_HEAVY_JOBS = 1 across GPU inference, Whisper and ffmpeg. Stagger overnight work only after scheduling approval. Add usage_ledger with per-provider requests and token reservations, actuals, daily and weekly windows, rolling cooldowns and warnings. Respect Retry-After, 429, five-hour and weekly limits. Route authorized overflow from included frontier allowance through Gemini, Groq, OpenRouter :free and local Ollama. Unknown spend blocks use. No paid API assumption.

Compile rough voice or text asks via `hub/orchestrator/spec_compiler.py` into a validated six-part engineering contract.
1. Goal and non-goals.
2. Guardrails, permissions and budget.
3. Phased execution plan.
4. Acceptance tests with evidence and success criteria.
5. Circuit breaker with at most two retries per failed step, then stop.
6. Escalation ladder from bounded worker to verifier to owner when blocked.

Add per-provider percentage allocation sliders backed by config/jarvis.toml, with dashboard controls in 1B. Example allocations are Claude 10%, Grok 20% and local Ollama 100%. Reserve against the allotted share of each provider's measured limit before dispatch. Respect cooldowns and overflow to authorized free/local providers when exhausted. Unknown limits or pricing fail closed. Tests cover concurrent reservations, rollover and exhaustion.

Use dynamic on-demand search_tools grouped by domain, returning only authorized relevant tool definitions. Test permissions and measure context use. Completion requires verified tool evidence receipts and stable idempotent external action IDs. Cross-model verification uses compact permitted artifacts. Lock evals/ read-only for coding agents and fail the gate on unauthorized edits, including changed test assertions or fixtures. Default tests use pure Python JSON fixtures and budgeted local Ollama evals with zero cloud tokens. Live cloud-model evals require explicit RUN_LIVE_EVALS=1 and approved provider budgets.

Implement hub/resources.py to monitor RAM, VRAM and nvidia-smi temperature. Pause heavy jobs at a configurable threshold of 78–80°C, resume below 70°C and fail safe if telemetry is unavailable. Tune for the target 12 GB VRAM and 64 GB RAM after verifying actual hardware. Benchmark one shared 7B–14B Q4 model, OLLAMA_NUM_PARALLEL=3, OLLAMA_MAX_LOADED_MODELS=1 and num_ctx 8k–16k. Keep the single heavy-job lease and RAM cap, reducing parallelism or context if measured memory requires it.

Stage 1A acceptance includes explicit-contract compilation, receipts, tool discovery bounds, per-provider quotas, overflow, context compaction, two-retry stop, eval integrity and crash-safe queue behavior. Run the gate, commit and stop for approval before 1B.

## 1B. Security gateway, firewall, approval dashboard and briefing engine
Place the deterministic MCP gateway before every tool. Enforce tier RBAC, named tools, argument validation, rate limits, egress allowlists, emergency stop, redacted append-only JSONL audit and encrypted gateway-only secret injection. Screen untrusted web, email, screen, tool and cross-agent inputs using LlamaFirewall or PromptGuard 2 plus deterministic controls. No classifier grants authority. Require human approval bound to exact action, actor, destination, payload and expiry for any send, post, spend, signup, wallet operation, destructive change or sensitive device command. Reject replay and mutation.

Build the briefing command and mobile-friendly localhost view for “Hey Jarvis, what's going on?” Show completed work with receipts, approval_queue, private reminders and medication alerts from the local vault, home alerts and usage. No inbound WAN listener. Expose the Stage 1A provider sliders with validated allocations and usage warnings. Add a zero-model-token Python health check scheduled for 02:30 local time after owner approval. Check adapter heartbeats, Docker, available disk, required drive and SQLite health. Report failures only in the morning briefing. Add a weekly Sunday sandbox optimizer that proposes up to three eval-verified diffs with evidence and rollback, individually queued for one-tap approval. No automatic production edits or scheduling until authorized. Evaluate injection, tier leaks, budgets, overflow degradation, approvals, circuit breaker, crash recovery, concurrent claims and false completion. Run the full gate, commit and stop for approval before Stage 2.

## 2. Shared memory and devices
Keep tier1_private medical, medication, banking, tax and sensitive records isolated locally with no other agent access. No free cloud processing. Any zero-retention exception requires separate explicit approval. Use Zengram Postgres and pgvector via MCP for tier2_ops tasks, code, CRM and scheduling, shared only with trusted Jarvis, Owner Bot, Claude and Codex identities. Ops can read public data. Isolate tier3_public social, clips and outreach drafts in credential-free Docker with no private or ops access. Test every read/write direction and revocation.
Add devices/ registry with opt-in local mDNS/Bonjour pairing and Home Assistant, Matter or MQTT bridges. Enforce read_only for sensors and appliances, safe_control for lights and timers, approval_required for locks, garage, thermostat, messaging and spending. Test stale devices, spoofed identity and denied commands.

## 3. Computer control and remote bridge
Use Playwright MCP for browser DOM tasks. Evaluate Opensky (https://saadkamal.github.io/opensky/), OpenDive or Cua for native desktop work and local shortcuts. Desktop Control OFF must revoke both capture and input immediately. Split streaming voice/planning (local Whisper or approved Gemini Live or OpenAI Realtime) from asynchronous actions. Remote phone, car and Owner Bot triggers require outbound-only Tailscale or an authenticated queue with named actions only. Never execute arbitrary shell input. Test revoked sessions, lost connectivity and concurrent speech.

## 4. Local media
Process authorized media with yt-dlp, Whisper.cpp and ffmpeg under the shared heavy-job cap. Produce vertical clips, captions, previews and a batch scheduling queue. Support clipping drip, a 14-day zero-cost Instagram brand test and client workflows. Test rights metadata, renders, timing and duplicate prevention. Require approval before publishing. No paid inference.

## 5. Revenue and self-funding
Implement modules/revenue/ over local SQLite leads, outreach_drafts, clients, deliverables and revenue_ledger. Plan permitted business audits via Playwright or approved Outscraper, plain-template warm leads, hosted Retell/Vapi after-hours configuration only, white-label delivery tracking and authorized Smart Glasses POV and mentorship ingestion. No local Ollama handling live client calls. Restrict cold outreach to reviewed CAN-SPAM compliant B2B email with suppression handling. No automated cold SMS or mass Instagram DMs.
No additional spend before $1,000 collected. Then model 80–85% debt payoff and the complementary 15–20% upgrade reserve. Ledger allocations are proposals, never authority to move funds. Test reconciliation, privacy, suppression, approvals and duplicate charges.
