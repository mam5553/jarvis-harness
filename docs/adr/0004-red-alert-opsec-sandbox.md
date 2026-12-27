# ADR-0004: Fail-Closed Red-Alert OPSEC Sandbox Mode

- **Status:** Accepted
- **Date:** 2026-12-27

## Context

During isolated demos, security testing, or localhost/staging verification, an operator may need a hard visual and runtime guarantee that the agent cannot touch external hosts, production paths, or non-allowlisted network targets. Soft feature flags that a model or scheduler can toggle are insufficient under adversarial inputs.

## Decision

Jarvis implements **Red-Alert Sandbox Mode** (`hub/control/red_alert_sandbox.py`, documented in `docs/RED_ALERT_SANDBOX.md`):

- **Manual-only arming:** Starts `false` by default and can only be armed via an authenticated, CSRF-protected dashboard request with explicit confirmation (`{"confirm": true, "source": "dashboard"}`). Model tools, chat commands, schedulers, and webhooks cannot arm or disarm it.
- **Fail-closed atomic persistence:** State is written atomically (`NamedTemporaryFile` + `fsync` + `os.replace`) to `<state_dir>/red_alert_sandbox.json`. Any corrupt JSON, unexpected key, or invalid type fails closed to `false` and logs a `state_corrupt` audit entry.
- **Strict scope containment:** Only loopback and explicitly file-configured `staging_allowlist` targets are permitted; path containment resolves symlinks and blocks alternate data streams.

## Trade-offs

- **Pros:** Provides a verifiable, fail-closed operational boundary with clear UI feedback (`theme: "red-alert"`) and full audit logging.
- **Cons:** Staging allowlists must be edited directly in the state file rather than through an HTTP endpoint, trading convenience for tamper resistance.

## Consequences

- Security demos and self-testing workflows run with deterministic blast-radius containment verified by `tests/test_red_alert_sandbox.py`.
