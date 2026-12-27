# JARVIS engineering rules

Read CLAUDE.md, docs/ROADMAP.md and docs/SECURITY.md first. Only implement the approved stage. The live runtime is under dev. The hub contains an isolated Stage 1A harness. External adapters stay disabled until explicitly authorized. Configuration is data, never permission. The single executive uses existing SQLite state and fixed tools behind the existing governor. No routine model council. Review proposed integrations using docs/UPGRADE_POLICY.md.

Run npm.cmd test from this folder in PowerShell. The direct equivalent is pwsh -NoProfile -File scripts/check_stage.ps1 -Stage 1A. See docs/TESTING.md for setup. Always use pytest -x --tb=short. Query Graphify MCP first when connected. Stage 0 legacy outcomes are governed by docs/LEGACY_TEST_BASELINE.md. New failures, errors or skips block the gate. No new runtime server in Stage 1A. Keep the Stage 0 evals unchanged. Never modify tests to make failures disappear. Missing integrations must be disabled, documented with TODOs and fail explicitly. No secret values, IDs or private records in prompts, logs, fixtures, commits or sandboxes. No external changes or new services by default.

Back up every existing file next to it before editing as <file>.bak_<job>_YYYYMMDD_HHMMSS. Show diffs. Never access credentials or change protected runtime files. Off limits include phone.key, auth.json, dev/jarvis_interface/app.py, dev/jarvis_interface/static/index.html, dev/jarvis_interface/run.py, dev/jarvis_input_bus/voice.py, start_jarvis.ps1, governor, integrity baselines, emergency controls, safe mode, scheduled tasks and sealed tests. No deleting, installing or deploying without the relevant authorization. Never restart the dashboard. Only commit reviewed allowlisted source after a green gate. Stop for approval between stages.

## Strict Low-Usage Coding Protocol

- Query Graphify first when connected, before grepping or opening files. Use `rg` and read only needed line ranges. Never dump whole files or long logs.
- During development run only the targeted test file with `python -B -m pytest -x --tb=short <file>` (use the existing isolated Python if needed). Run full `npm.cmd test` once at the end.
- Keep stage diffs small (10–15 files max), status replies concise, and never re-read files already inspected.
