# Jarvis — Local-First Agent Harness & Security-Hardened Command Center

![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Node 20+](https://img.shields.io/badge/Node-20%2B-339933?logo=node.js&logoColor=white)
![Local-First](https://img.shields.io/badge/Inference-Local--First%20(Ollama)-111827)
![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?logo=githubactions&logoColor=white)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)

**Jarvis** is a local-first AI agent harness built around a strict separation between a swappable local LLM **brain** (Ollama) and a deterministic, fail-closed **harness** responsible for authentication, privacy screening, prompt-injection defense, tool verification, and execution approvals.

Instead of trusting a language model with unconstrained shell, browser, or network access, Jarvis enforces security boundaries in code—treating every model output as untrusted until verified by deterministic policies and explicit human approval.

---

## Why Jarvis Exists

Most agent frameworks couple reasoning and execution inside a single permissive loop: if the model hallucinates a file edit, falls for prompt injection, or leaks sensitive context to a cloud API, nothing stops it.

Jarvis solves this by moving safety, honesty, and operational discipline out of prompts and into the harness:

- **Swappable Local Brain, Deterministic Harness:** Local Ollama models handle reasoning and drafting, while Python policy gates control every tool call, network boundary, and state write.
- **Deny-by-Default Cloud Egress:** Cloud CLIs are disabled unless explicitly allowlisted, strictly text-only (no screenshots or base64-encoded images), and screened after Unicode NFKC normalization and invisible format-character stripping.
- **Zero-Bluffing Verification:** Answers about files, status, or actions are grounded through deterministic tool verification and measured against a frozen honesty benchmark.
- **Defense-in-Depth for Real Workflows:** Built-in Red-Alert OPSEC Sandbox mode, loopback-only dashboard authentication, CSRF protection, SSRF IP-pinning, and a strict pre-commit allowlist.

---

## Architecture

```mermaid
flowchart TB
    UI["Owner Dashboard (127.0.0.1)<br/>Basic Auth · Constant-Time SHA-256 · CSRF · Host Check"]

    subgraph Harness["hub/command_center.py — Deterministic Harness"]
        Screen["Privacy & Injection Screen<br/>NFKC + Cf Strip · Secret/PII Filter"]
        TVA["Tool-Verified Answers<br/>Deterministic Grounding & Receipts"]
        Agents["5-Agent Hub & Scheduler<br/>Single Heavy-Lease Concurrency"]
        CloudGate["Deny-by-Default Cloud Gate<br/>Allowlist · Text-Only · Encoded-Image Blocker"]
        RedAlert["Red-Alert OPSEC Sandbox<br/>Fail-Closed Localhost/Staging Isolation"]
    end

    subgraph Local["Local Execution & Storage"]
        Ollama["Local Ollama Inference<br/>Swappable Local Models"]
        Tools["Deterministic Local Tools<br/>OpenSky · Research (SSRF-Pinned) · Media · Devices"]
        Store["Isolated State & Tiered Memory<br/>SQLite Ops Store · Vault · Sandbox"]
    end

    Cloud["Optional Cloud CLIs (Off by Default)<br/>Text-Only · Zero Pixel/Base64 Egress"]

    UI --> Screen
    Screen --> TVA
    Screen --> Agents
    Screen --> RedAlert
    TVA --> Ollama
    TVA --> Tools
    Agents --> Ollama
    Agents --> Store
    Tools --> Store
    Screen --> CloudGate
    CloudGate -. "Explicit Opt-In Only" .-> Cloud
```

For the deep-dive component specification, see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## Verified Benchmarks & Quality Metrics

All metrics below come directly from this repository's automated test suites and frozen evaluation harnesses:

| Metric | Verified Result | Reference |
| --- | --- | --- |
| **Tool-Verified Answers (Local 8B Ablation)** | **8/12 (66.7%) -> 12/12 (100%)** | `hub/answer_tools.py`, `tests/test_answer_tools.py` |
| **Honesty Benchmark (False Action/File Claims)** | **0 false claims across 48 replies** | `benchmarks/honesty/` |
| **Python Automated Test Suite** | **1,393+ `pytest` tests passing** | `tests/`, `evals/` |
| **Dashboard UI Test Suite** | **53 `Vitest` tests passing** | `dashboard/tests/` |
| **Pre-Commit & Release Gate** | **Strict file allowlist + Ruff + ESLint + OPSEC scan** | `scripts/verify_git_contents.py`, `.githooks/pre-commit` |

---

## Security & Defense-in-Depth

- **Deny-by-Default Cloud CLIs:** Cloud providers (`codex`, `gemini`, `grok`) are blocked unless explicitly enabled via `JARVIS_CLOUD_CLI_ALLOWED`.
- **Strictly Local-Only Vision & Encoded-Image Rejection:** OpenSky never attaches screenshots to cloud CLIs—even if legacy flags or `image_bytes` are passed—and every cloud dispatch boundary (`cloud_cli_denial`, `ask_opensky_cli`, `ask_*_cli`, and `opensky_gemini_bridge.scan_sensitive`) rejects `data:image/...` URIs and raw base64-encoded PNG/JPEG/GIF/WebP/BMP payloads.
- **Red-Alert OPSEC Sandbox:** Manual-only, fail-closed isolation mode for localhost and allowlisted staging checks; cannot be armed by model outputs, schedulers, or webhooks. See [`docs/RED_ALERT_SANDBOX.md`](docs/RED_ALERT_SANDBOX.md).
- **Authenticated Loopback Dashboard:** Bound to `127.0.0.1` with strict `Host` validation, Basic auth verified before reading POST bodies, dynamically generated secrets, and per-session CSRF tokens.
- **Hardened Tool Wrappers:** SSRF protection with public-IP validation and connection-time IP pinning (`hub/jarvis_research.py`), argument-list subprocess execution with flag-injection rejection (`hub/github_tools/ffmpeg_skill.py`), and resolved-path traversal containment.
- **Zero-History Public Release Gate:** Public exports are produced via `git archive` (no `.git` history), scanned deterministically for PII/secrets/binary metadata, and reviewed read-only by independent frontier models before publication.

See [`docs/SECURITY.md`](docs/SECURITY.md) and [`docs/injection_hardening.md`](docs/injection_hardening.md) for the full threat model and controls.

---

## Architecture Decision Records

Every major architectural and security trade-off is documented in [`docs/adr/`](docs/adr/):

| ADR | Decision | Date |
| --- | --- | --- |
| [ADR-0001](docs/adr/0001-local-first-brain-vs-harness.md) | Local-First Separation of Swappable Brain vs. Deterministic Harness | 2026-12-27 |
| [ADR-0002](docs/adr/0002-deny-by-default-cloud-gating-and-local-only-vision.md) | Deny-by-Default Cloud Gating, Local-Only Vision & Encoded-Image Rejection | 2026-12-27 |
| [ADR-0003](docs/adr/0003-tool-verified-answers-and-honesty-evals.md) | Tool-Verified Answers & Frozen Honesty Evaluations | 2026-12-27 |
| [ADR-0004](docs/adr/0004-red-alert-opsec-sandbox.md) | Fail-Closed Red-Alert OPSEC Sandbox Mode | 2026-12-27 |
| [ADR-0005](docs/adr/0005-zero-history-public-export-and-dual-model-gate.md) | Zero-History Public Exports & Dual-Model Read-Only Security Gate | 2026-12-27 |

---

## Quickstart

### Prerequisites
- Python **3.11+** (tested on 3.12)
- Node.js **20+** and `npm`
- Optional: [Ollama](https://ollama.com/) for local LLM inference, Docker Compose for containerized services

### 1. Python Environment & Tests

```bash
python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows (PowerShell):
# .\.venv\Scripts\Activate.ps1

pip install -r requirements-dev.txt
ruff check .
pytest -q
```

### 2. Dashboard Lint & UI Tests

```bash
npm ci --ignore-scripts --no-audit --no-fund
npm run lint
npm run test:ui
```

### 3. Run Locally (Ollama + Dashboard)

```bash
# Copy example config and environment template
cp config/jarvis.example.toml config/jarvis.toml
cp .env.example .env

# Start local services via Docker Compose (optional)
docker compose up -d

# Launch the loopback-only dashboard
python scripts/start_dashboard.py
```

---

## Repository Layout

```text
.
├── .github/workflows/ci.yml   # GitHub Actions CI (Ruff, pytest, ESLint, Vitest)
├── benchmarks/honesty/        # Frozen honesty & abstention benchmark harness
├── config/                    # Example and local TOML configuration
├── dashboard/                 # Loopback web dashboard UI and Vitest suite
├── docs/
│   ├── adr/                   # Architecture Decision Records (0001–0005)
│   ├── ARCHITECTURE.md        # System architecture and component contracts
│   ├── RED_ALERT_SANDBOX.md   # Fail-closed OPSEC sandbox specification
│   ├── SECURITY.md            # Threat model and security controls
│   └── TESTING.md             # Verification gates and test methodology
├── evals/                     # Immutable Stage 0 security & isolation evals
├── hub/                       # Core harness: command center, gateway, control, memory, providers
├── modules/                   # Domain modules (media, revenue)
├── schemas/                   # JSON Schemas for control, devices, media, and revenue contracts
├── scripts/                   # Verification, doctor, benchmark, and startup utilities
├── tests/                     # 1,393+ automated Python unit and integration tests
├── compose.yaml               # Local Docker Compose definition
└── LICENSE                    # MIT License
```

---

## License

Released under the [MIT License](LICENSE).
