# Red-Alert Sandbox Mode

Red-Alert Sandbox Mode is a manual-only, fail-closed operating mode for isolated
hackathon demos and localhost/staging self-pentest checks. It starts **OFF** by
default and cannot be armed by model tools, command text, schedulers, or
webhooks.

## State and Persistence

- State file: `<state_dir>/red_alert_sandbox.json` (next to the hub SQLite
  store, never inside `command_center.json`).
- Writes use `tempfile.NamedTemporaryFile` + `fsync` + `os.replace` for atomic
  updates.
- Missing file defaults to `red_alert_sandbox_mode: false`.
- Corrupt JSON, non-object roots, unknown keys, or invalid field types fail
  closed to `false` and append a `state_corrupt` record to the audit log.
- User-configured staging targets live solely in the JSON file's
  `staging_allowlist` list of hostnames, IPs, or CIDRs. Invalid entries are
  ignored and audited as `state_corrupt`. No HTTP route modifies the allowlist.

Example state file (placeholder values only):

```json
{
  "red_alert_sandbox_mode": false,
  "staging_allowlist": ["192.168.10.20", "10.20.0.0/24", "app.internal"]
}
```

## HTTP API

All routes inherit the runtime server's `127.0.0.1:<port>` Host check and Basic
authentication (`owner:<owner_code>`). POST routes additionally require the
CSRF token (`X-CSRF-Token` header or matching `csrf` JSON field).

- `GET /api/red-alert/status`
  - Returns:
    - `red_alert_sandbox_mode` (`bool`)
    - `banner` (`str`, empty when disarmed)
    - `scope` (`"isolated-localhost-staging-only"`)
    - `staging_allowlist` (`list[str]`)
    - `theme` (`"red-alert"` when armed, `"normal"` otherwise)
- `POST /api/red-alert/arm`
  - Exact body: `{"confirm": true, "source": "dashboard"}` (optional `csrf`
    stripped by runtime dispatch).
  - Missing/non-boolean `confirm`, wrong `source`, or extra keys return `400`
    and record a `refused_arm` audit entry.
- `POST /api/red-alert/disarm`
  - Exact body: `{"source": "dashboard"}` (one-click disarm; no confirmation
    dialog required).
  - Wrong `source` or extra keys return `400` and record a `refused_disarm`
    audit entry.

Static asset: `GET /red_alert_controls.js` is served from the runtime's
explicit static allowlist.

## Manual-Only Arming Boundary

- `RedAlertSandboxController.arm_from_dashboard(payload)` is called solely by
  the dashboard route dispatch in `hub/command_center.py`.
- `RedAlertSandboxController.refuse_automated_arm(origin)` always audits
  `refused_arm` and raises `RedAlertDenied`.
- No tool registry, command-text handler, scheduler job, or webhook can arm
  the mode.

## Target Isolation Policy (`check_target`)

Every call to `check_target(target, access="read", actor="sandbox")` returns a
`TargetDecision(allowed, reason, normalized)` and logs either `target_allowed`
or `target_blocked`.

- **When disarmed**: every target is denied with `"sandbox mode is not armed"`.
- **Allowed network targets (when armed)**:
  - Loopback: `localhost` (case-insensitive, trailing dot tolerated),
    `127.0.0.0/8`, `::1`, and IPv4-mapped `::ffff:127.x.x.x`.
  - Explicitly allowlisted RFC1918 / link-local / ULA / unspecified staging
    entries (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
    `169.254.0.0/16`, `0.0.0.0/32`, `fc00::/7`, `fe80::/10`, `::/128`) or
    local staging hostnames (single-label or suffixes such as `.local`,
    `.internal`, `.lan`, `.home.arpa`, `.test`, `.staging`).
  - Only `http` and `https` schemes are permitted for URLs.
- **Always blocked (even if allowlisted)**:
  - Tailscale CGNAT range `100.64.0.0/10` (including IPv4-mapped forms), the
    Tailscale IPv6 range `fd7a:115c:a1e0::/48`, and `*.ts.net` / `ts.net` hostnames.
  - Public IPs and public domains.
  - Non-loopback hostnames not in `staging_allowlist`.
  - Obfuscated IPs: decimal integer (`2130706433`), hex (`0x7f000001`), octal
    octets (`0177.0.0.1`), and shortened dotted forms (`127.1`).
  - URLs with userinfo (`user:pass@host`) and non-HTTP schemes (`file://`,
    `gopher://`, `ftp://`, etc.).
- **Filesystem rules**:
  - UNC and Windows device paths (`\\?\`, `\\.\`) are always blocked.
  - NTFS alternate data streams (any colon after the drive designator, such as
    `notes.txt:hidden` or `notes.txt::$DATA`) are always blocked.
  - Personal folders under `Path.home()` (`Documents`, `Desktop`, `Downloads`,
    `.ssh`, `.aws`, `.gnupg`), common wallet profile directories, and browser
    profile directories are always blocked.
  - Secret, environment, key, and vault files (`.env`, `.env.*`, `*.pem`,
    `*.key`, `id_rsa*`, `credentials*`, `secrets*`, `vault*`) are always
    blocked.
  - Paths are resolved with `resolve(strict=False)` and compared using
    `os.path.normcase` and `os.path.commonpath` to catch traversal (`..`) and
    symlink escapes.
  - Only **read** access inside `<state_dir>/red_alert_workspace` is allowed;
    writes are always denied.

## Audit Log

Append-only JSON Lines file at `<state_dir>/red_alert_audit.jsonl`. Each line
contains:

- `timestamp`: UTC ISO 8601 timestamp
- `event`: `arm`, `disarm`, `refused_arm`, `refused_disarm`, `target_allowed`,
  `target_blocked`, or `state_corrupt`
- `actor`: origin or principal label
- `detail`: sanitized metadata (`target` redacted for URL userinfo/query
  secrets and truncated to 200 characters, plus `reason`)

Request headers and tokens are never logged.

## Dashboard UI

- Banner text when armed:
  `RED-ALERT SANDBOX MODE ARMED — ISOLATED / LOCALHOST-STAGING ONLY`
- Banner button `DISARM & RETURN TO NORMAL` disarms immediately with one click.
- Right-pane control card near the kill switch displays status and opens a
  confirmation `<dialog>` before sending the arm request.
- When armed, `dashboard/red_alert_controls.js` adds class
  `red-alert-sandbox` to `<html>` and `<body>`. CSS rules scoped under
  `html.red-alert-sandbox[data-theme]` override theme variables to reds across
  all dashboard themes.
- On status fetch failure from an unknown initial state, the UI stays in normal
  mode and never arms itself.
