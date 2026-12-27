# ADR-0005: Zero-History Public Exports & Dual-Model Read-Only Security Gate

- **Status:** Accepted
- **Date:** 2026-12-27

## Context

Long-lived local development repositories accumulate commit history, temporary artifacts, and machine-specific references that can accidentally expose personal identity, local paths, network topology, or credentials if pushed directly to a public remote. Relying on a single regex pass or a single reviewer leaves blind spots for subtle runtime leaks.

## Decision

Jarvis enforces a three-stage publication gate before any public release:

1. **Strict tracked-file allowlist:** `.githooks/pre-commit` runs `scripts/verify_git_contents.py`, ensuring only explicitly reviewed source files enter the Git index and immutable Stage 0 security evals remain untouched.
2. **Zero-history clean export:** Public bundles are generated via `git archive` into a fresh directory with zero `.git` metadata, then scanned deterministically for identity patterns, filesystem paths, private network ranges, credential tokens, forbidden filenames, and binary EXIF/XMP/IPTC metadata.
3. **Independent dual-model read-only sign-off:** Two independent frontier models perform read-only OPSEC and application-security audits against the exported tree, with SHA-256 manifest verification confirming the export is byte-for-byte unchanged before human push approval.

## Trade-offs

- **Pros:** Prevents historical secret leaks, catches both static PII and subtle runtime egress bugs (such as text-encoded image payloads), and keeps human approval as the final release gate.
- **Cons:** Adds explicit allowlist maintenance when introducing new files and requires sequential audit passes before public publication.

## Consequences

- Every public release is reproducible, auditable, and free of private development history.
