# ADR-0002: Deny-by-Default Cloud Gating, Local-Only Vision & Encoded-Image Rejection

- **Status:** Accepted
- **Date:** 2026-12-27

## Context

Desktop-review workflows (OpenSky) and owner chat can accidentally expose banking windows, credentials, or private screen content if cloud CLI providers are enabled implicitly or if raw screenshots are forwarded to third-party APIs. Even when binary image attachments are disabled, a caller or prompt could still embed a `data:image/...;base64,...` URI or raw base64-encoded image payload inside text.

## Decision

Jarvis enforces a multi-layer egress boundary for every cloud CLI provider (`codex`, `gemini`, `grok`):

1. **Deny-by-default provider allowlist:** Cloud CLIs are disabled unless explicitly listed in `JARVIS_CLOUD_CLI_ALLOWED`.
2. **Normalized text screening:** Outbound text is normalized with Unicode NFKC and stripped of invisible format characters (`Cf`) before checking `PRIVATE_OUTBOUND`, `CLOUD_SECRET`, and gateway policies.
3. **Strictly local-only vision:** `ask_codex_cli`, `ask_gemini_cli`, `ask_grok_cli`, and `ask_opensky_cli` never attach screenshot bytes—even if legacy `image_bytes` arguments or environment flags are supplied.
4. **Encoded-image rejection at every cloud boundary:** `contains_encoded_image` blocks `data:image/...` URIs and raw base64 PNG, JPEG, GIF, WebP, and BMP payloads (including line-wrapped and base64url variants) inside `cloud_cli_denial`, all direct `ask_*_cli` / `ask_opensky_cli` methods, and `opensky_gemini_bridge.scan_sensitive`.

## Trade-offs

- **Pros:** Eliminates silent cloud egress, prevents both binary and text-encoded pixel leakage, and defends against direct-caller bypasses.
- **Cons:** Operators who want cloud text assistance must opt in explicitly via environment configuration, and visual pixel inspection remains local-only until a verified pixel-classification and redaction pipeline exists.

## Consequences

- Regression tests in `tests/test_opensky.py` verify that neither binary `image_bytes` nor base64-encoded image strings can reach `run_cli`, while normal prose and source code pass cleanly.
