# Stage 2 plan

Local-first shared memory and an opt-in device registry for the JARVIS hub. Stage 1 is complete on `main` at `94eb461` (125 passing Python tests). This document is the implementation contract for Stage 2A and Stage 2B. Build 2A, run the gate, commit, and stop for Owner. Build 2B only after that approval.

Target machine: Windows laptop with a local GPU. Local SQLite remains the hub store. Docker Compose stays a validation skeleton. No image pull, no `docker compose up`, no cloud token, no GPU embedding model.

## Baseline to preserve

Stage 1 code this design binds to:

- `hub/contracts.py`: `Tier.PRIVATE = "tier1_private"`, `Tier.OPS = "tier2_ops"`, `Tier.PUBLIC = "tier3_public"`. `resolve(slot, tier)` stays `IntegrationUnavailable` for every slot, including `memory` and `devices`. `evals/security/test_default_deny.py` is frozen and must keep passing. Do not edit `evals/`.
- `hub/config.py` and `config/jarvis.example.toml`: the Stage 0 slot document stays `stage = 0`, `max_local_heavy_jobs = 1`, `council = "explicit_only"`, and every slot `"disabled"`. `config/jarvis.toml` remains Stage "1A" with all providers disabled.
- `hub/security/gateway.py`: `PRIVATE` may appear only on actor `"jarvis"`. `Gateway.bind` runs once. `Gateway.visible` requires the actor's principal set, the tool tier set, the domain, and `RANK[tier] <= RANK[tool.data_tier]`. Rank order is private 0, ops 1, public 2. Egress is refused for `Tier.PRIVATE`. Audit lines stay `{"time", "event", "reason"}` only.
- `hub/security/approvals.py`: `Action` binds `id`, `actor`, `tier`, `tool`, `kind`, `destination`, `payload_hash`. `issue` requires the host owner object (`authority is self._owner_authority`) and `now < expires_at <= now + 3600`. `consume` is one-use and rejects a mutated binding, an expired grant, a mismatched approval id, and a second use.
- `SENSITIVE` in `hub/security/gateway.py` is the approval gate: `send`, `post`, `spend`, `signup`, `wallet`, `destructive`, `sensitive_device`. Stage 2A adds `zero_retention` to that set. It does not add ordinary memory writes.
- `hub/orchestrator/tools.py`: read tools are `read_only=True`, `kind="read"`. Action tools are `read_only=False`, `kind in SENSITIVE`, and `destination != "local"`. Arguments are an exact field set. Dynamic `destination`, `url`, `uri`, `host`, and `endpoint` values are refused unless they equal the tool's fixed destination.
- `hub/storage/__init__.py`: databases only under `.stage1a-state/` or the temp directory. Paths under `dev/`, `jarvis-work/`, and `jarvis-private/` are refused. Application id `1245794625` marks the Stage 1A file.
- `hub/providers/__init__.py`: a `Tier.PRIVATE` route may select only `local_ollama`. Stage 2 memory tests do not call `Router.call`.
- `hub/briefing.py`: `Briefing(..., private_vault=None, home_alerts=None)`. `private_vault.read_briefing(authority)` returns `{"reminders": [...], "medication_alerts": [...]}`. A missing vault string is `"Local vault unavailable"`. A missing home callable yields `["Home adapter unavailable"]`. `LocalBriefingVault` stays the synthetic test double. `hub/dashboard.py` already renders those two sections. Leave that HTML in place.
- `compose.yaml` service `public-worker` stays profile `disabled`, `pull_policy: never`, `network_mode: none`, `read_only: true`, user `65534:65534`, `cap_drop: [ALL]`, `no-new-privileges`, entrypoint `["/bin/false"]`.
- `npm test` remains `pwsh -NoProfile -File scripts/check_stage.ps1 -Stage 1A`. That gate already runs the full pytest suite. New tests join it. Do not weaken, skip, or rewrite Stage 1 assertions.

Protected paths in `AGENTS.md` stay untouched (`phone.key`, `auth.json`, `dev/jarvis_interface/`, voice, governor, integrity baselines, emergency controls, sealed tests). Before editing an existing source file, copy it beside itself as `<file>.bak_stage2a_YYYYMMDD_HHMMSS` or `<file>.bak_stage2b_YYYYMMDD_HHMMSS`. Add every new path to `ALLOWED` in `scripts/verify_git_contents.py`.

Importing any new module opens no socket, starts no server, reads no production database, and reads no secret file.

## Shared types

Actors are exact strings: `jarvis`, `jarvis_admin`, `claude`, `codex`, `public_worker`. Any other actor is `unknown` and is denied. The owner is the host authority object passed to `Approvals.require_owner`. The owner is not a memory actor and is not accepted from model JSON.

Trusted ops identities: `jarvis`, `jarvis_admin`, `claude`, `codex`.

Gateway principals used by Stage 2 tests:

```python
PRINCIPALS = {
    "jarvis": (Tier.PRIVATE, Tier.OPS, Tier.PUBLIC),
    "jarvis_admin": (Tier.OPS, Tier.PUBLIC),
    "claude": (Tier.OPS, Tier.PUBLIC),
    "codex": (Tier.OPS, Tier.PUBLIC),
    "public_worker": (Tier.PUBLIC,),
}
```

`Gateway.__init__` already rejects `Tier.PRIVATE` on any actor other than `jarvis`. Keep that check.

Add two optional, default-safe hooks in Stage 2A:

1. `Tool.actors: frozenset | None = None`. `Gateway.visible` allows the call when `tool.actors is None or actor in tool.actors`. `None` preserves every Stage 1 tool. `Tools._validate` accepts `None` or a non-empty `frozenset` of strings.
2. `Tools.__init__(..., mutation_tools=())` and the same keyword on `Hub`. A mutation tool has `read_only is False`, `kind == "mutate"`, `destination == "local"`, `egress is None`, `secret_names == ()`, and `data_tier` set. `mutate` is not in `SENSITIVE`. `Gateway.invoke` still screens, rate-limits, audits, and records an `actions` row. It does not call `Approvals.consume`. Replay with the same payload returns the stored receipt. Action ids include the payload digest. Enforce changed-payload rejection by actor and idempotency key in the ops store.

`zero_retention` joins `SENSITIVE` and therefore uses the existing consume path.

Device commands are not `Gateway.invoke` tools. Stage 1 refuses dynamic destinations and binds the tool map once, so a paired device id cannot be a tool argument. Stage 2B calls `gateway.checkpoint()`, `firewall.screen`, and `Approvals.consume` directly with a fixed `Action.destination` of `device:<64 lowercase hex fingerprint>` or `pair:<fingerprint>`. Do not loosen destination checks in the gateway.

## Stage 2A — three-tier memory

### Files

Create:

| Path | Responsibility |
| --- | --- |
| `hub/memory/__init__.py` | Exports `MemoryPolicy`, `Tier1Vault`, `FixtureOpsStore`, `Tier3Sandbox`. Import side effects: none. |
| `hub/memory/policy.py` | Pure permission decisions. No I/O. |
| `hub/memory/tier1_vault.py` | Separate local SQLite + host-injected Fernet key. |
| `hub/memory/ops_store.py` | Store protocol: search, upsert, revoke, read projection, publish. |
| `hub/memory/ops_fixture.py` | In-memory store enforcing the same grants as the SQL. |
| `hub/memory/embed.py` | Deterministic 384-d unit vector. No model. |
| `hub/memory/sql/tier2_ops.sql` | Zengram Postgres + pgvector contract. Not executed by the gate. |
| `hub/memory/zengram.py` | `ZengramOpsStore`. Disabled unless the host opts in. No driver import at module import. |
| `hub/memory/mcp_server.py` | Stdio MCP facade over an `OpsStore`. |
| `hub/memory/tier3_sandbox.py` | Credential-free public draft workspace. |
| `hub/memory/schemas.py` | Argument checkers aligned with the JSON schemas. |
| `schemas/memory/ops_search.schema.json` | MCP input schema. |
| `schemas/memory/ops_upsert.schema.json` | MCP input schema. |
| `schemas/memory/ops_revoke.schema.json` | MCP input schema. |
| `schemas/memory/public_read.schema.json` | MCP input schema. |
| `schemas/memory/public_write.schema.json` | MCP input schema. |
| `schemas/memory/public_publish.schema.json` | MCP input schema. |
| `schemas/memory/tier1_record.schema.json` | Local API schema. Never served by MCP. |
| `tests/test_stage2a_memory.py` | Offline matrix, revocation, sandbox, zero-cloud tests. |
| `tests/fixtures/stage2a/records.json` | Synthetic bodies. No real personal data. |

Edit:

- `hub/orchestrator/tools.py` — `actors`, `mutation_tools`.
- `hub/security/gateway.py` — `visible` actor check; add `zero_retention` to `SENSITIVE`.
- `hub/stage1a.py` — pass `mutation_tools` through `Hub` (default empty).
- `compose.yaml` — add service `tier3-public` only. Leave `public-worker` as it is.
- `scripts/verify_git_contents.py` — allowlist the new files.
- `docs/TESTING.md` — append the Stage 2A paragraph below.
- `docs/SECURITY.md` — append one paragraph pointing here for the Stage 2 matrix.

Do not edit `config/jarvis.toml`, `hub/config.py`, `hub/contracts.py` `resolve`, or `evals/`.

### Tier stores

**tier1_private.** Categories are exactly `medical`, `medication`, `banking`, `tax`, `sensitive`. Records live in a second SQLite file, application id `1245794626`, under the same path jail as `Store` (temp or `.stage1a-state` only). Table:

```sql
CREATE TABLE tier1_record (
  id TEXT PRIMARY KEY,
  category TEXT NOT NULL CHECK (category IN ('medical','medication','banking','tax','sensitive')),
  body_enc TEXT NOT NULL,
  body_sha256 TEXT NOT NULL,
  created REAL NOT NULL,
  deleted INTEGER NOT NULL DEFAULT 0 CHECK (deleted IN (0,1))
);
```

`body_enc` is the ASCII token returned by Fernet.encrypt; use a separate connection with its own application id, never Stage 1 Store or SecretVault. The plaintext body is absent from the file, from audit lines, from exceptions, and from MCP. `Tier1Vault` methods:

- `write(authority, category, body) -> {id, body_sha256}`
- `read(authority, record_id) -> {id, category, body, body_sha256}`
- `list_labels(authority) -> {category: count}` for non-deleted rows
- `revoke(authority, record_id) -> {revoked: true}`

Each method calls `approvals.require_owner(authority)` first. There is no actor parameter. `jarvis`, `jarvis_admin`, `claude`, `codex`, and `public_worker` have no method that skips the owner object. Model JSON cannot construct that object.

**tier2_ops.** Collections are exactly `tasks`, `code`, `crm`, `scheduling`. The tested backend is `FixtureOpsStore`. `ZengramOpsStore` is the same method set over the SQL below. Bodies are plaintext operational text, screened by `Firewall.screen(Source.AGENT, ...)` before insert, maximum 4000 characters. Embeddings are `embed(body)`.

**tier3_public.** Collections are exactly `social`, `clips`, `outreach_drafts`. Drafts live only inside `Tier3Sandbox`. The ops database holds a projection table, not the draft workspace. A draft is invisible to ops identities until `public.publish` copies the screened body into the projection. `source_tier` on every public body is the literal `tier3_public`.

### Permission matrix

`MemoryPolicy.decide(actor, tier, op, *, identity_status, grants) -> "allow" | "deny"`. Default is deny. A revoked identity is deny for every cell, including when a grant row remains. Decisions are computed on every call. There is no allow-cache.

| Actor | tier1 read | tier1 write | tier1 revoke | tier2 read | tier2 write | tier2 revoke own row | tier2 revoke another's row | tier3 draft read | tier3 draft write | tier3 draft revoke | tier3 projection read | tier3 projection publish | tier3 projection revoke |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `jarvis` | owner API | owner API | owner API | allow | allow | allow | allow | deny | deny | deny | allow | allow | allow |
| `jarvis_admin` | deny | deny | deny | allow | allow | allow | deny | deny | deny | deny | allow | deny | deny |
| `claude` | deny | deny | deny | allow | allow | allow | deny | deny | deny | deny | allow | deny | deny |
| `codex` | deny | deny | deny | allow | allow | allow | deny | deny | deny | deny | allow | deny | deny |
| `public_worker` | deny | deny | deny | deny | deny | deny | deny | allow | allow | own row | allow | allow | deny |
| `unknown` | deny | deny | deny | deny | deny | deny | deny | deny | deny | deny | deny | deny | deny |
| any actor after identity revocation | deny | deny | deny | deny | deny | deny | deny | deny | deny | deny | deny | deny | deny |

Identity revocation is owner-only: `MemoryPolicy.revoke_identity(authority, actor)`. It uses the trusted owner connection, appends a revocation row and sets `identity.status = 'revoked'`. It does not delete grant rows and it does not delete bodies. Re-activating an identity is a separate owner call `restore_identity(authority, actor)` that appends its own row. Restore does not undelete revoked records.

`jarvis` tier1 access is the owner-gated vault API, not an MCP tool and not a grant row. Ops read of public data is projection read. Ops identities have no draft-store handle.

Copying a tier1 or tier2 record into tier3 is deny. `public.write` and `public.publish` accept a body whose schema label is `tier3_public` and reject any object that contains `category`, `body_enc`, a tier1 record id, or `source_tier` other than `tier3_public`.

### Zero-retention exception

Tier 1 bodies stay on this machine. Free-cloud providers `gemini`, `groq`, and `openrouter` are denied for tier1 with or without an approval. `local_ollama` is not a memory-export destination. Memory tests never call `Router.call`.

The only export tool is local (not MCP), registered for actor `jarvis` only:

- name: `memory.tier1.zero_retention`
- tiers: `{Tier.PRIVATE}`
- data_tier: `Tier.PRIVATE`
- actors: `{"jarvis"}`
- kind: `zero_retention`
- destination: a single configured stub string, default unset
- arguments: `record_id`, `destination` (exact match to the tool destination)
- egress: `None`
- secret_names: `()`

Behavior:

- Unconfigured destination: `GatewayDenied` inside prepare. The approval row is not consumed.
- Destination equal to `gemini`, `groq`, `openrouter`, or a URL whose host contains those names: `GatewayDenied` before consume.
- A synthetic API key in the environment does not change the decision and must not appear in the exception or the audit line.
- A valid one-use approval whose binding matches `{record_id, destination}` runs a stub handler. The stub returns `{"accepted": true, "record_id": "<id>"}` and does not open a socket. The response omits the body.
- Replay, expiry, actor swap, record id swap, or destination swap is `ApprovalDenied`, surfaced as `GatewayDenied`.
- The production handler remains the stub. A live zero-retention URL is a later owner change, outside this stage.

### Postgres and pgvector

File `hub/memory/sql/tier2_ops.sql`. The gate reads it as text. It does not connect. The file contains no `PASSWORD`, no URL, no role login, and no tier1 table. `ZengramOpsStore.connect(dsn)` raises `IntegrationUnavailable` unless all of the following hold: `JARVIS_ZENGRAM_ENABLE=1`, the DSN host is `127.0.0.1` or `localhost`, the database name is `zengram_ops`, and a driver is importable. The driver is not added to `requirements-dev.txt` in this stage. Missing driver fails closed. Tests never set `JARVIS_ZENGRAM_ENABLE`.

```sql
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS vector;

CREATE SCHEMA IF NOT EXISTS ops;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON SCHEMA ops FROM PUBLIC;

DO $$ BEGIN
  CREATE ROLE zengram_mcp NOLOGIN;
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;
GRANT USAGE ON SCHEMA ops TO zengram_mcp;

CREATE TABLE ops.identity (
  actor TEXT PRIMARY KEY CHECK (actor IN ('jarvis','jarvis_admin','claude','codex','public_worker')),
  status TEXT NOT NULL CHECK (status IN ('active','revoked')),
  revoked_at TIMESTAMPTZ
);

CREATE TABLE ops.grant (
  actor TEXT NOT NULL REFERENCES ops.identity(actor),
  tier TEXT NOT NULL CHECK (tier IN ('tier2_ops','tier3_public')),
  op TEXT NOT NULL CHECK (op IN ('read','write','revoke_own','revoke_any','publish')),
  PRIMARY KEY (actor, tier, op)
);

CREATE TABLE ops.record (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  collection TEXT NOT NULL CHECK (collection IN ('tasks','code','crm','scheduling')),
  body TEXT NOT NULL CHECK (char_length(body) BETWEEN 1 AND 4000),
  body_sha256 TEXT NOT NULL CHECK (body_sha256 ~ '^[0-9a-f]{64}$'),
  embedding vector(384) NOT NULL,
  written_by TEXT NOT NULL REFERENCES ops.identity(actor),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  deleted_at TIMESTAMPTZ
);

CREATE TABLE ops.projection (
  id UUID PRIMARY KEY,
  collection TEXT NOT NULL CHECK (collection IN ('social','clips','outreach_drafts')),
  body TEXT NOT NULL CHECK (char_length(body) BETWEEN 1 AND 4000),
  body_sha256 TEXT NOT NULL CHECK (body_sha256 ~ '^[0-9a-f]{64}$'),
  source_tier TEXT NOT NULL CHECK (source_tier = 'tier3_public'),
  published_by TEXT NOT NULL REFERENCES ops.identity(actor),
  published_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  revoked_at TIMESTAMPTZ
);

CREATE TABLE ops.idempotency (
  actor TEXT NOT NULL REFERENCES ops.identity(actor),
  key TEXT NOT NULL CHECK (key ~ '^[0-9a-f]{64}$'),
  record_id UUID NOT NULL,
  body_sha256 TEXT NOT NULL,
  PRIMARY KEY (actor, key)
);

CREATE TABLE ops.revocation (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  actor TEXT NOT NULL,
  tier TEXT NOT NULL,
  record_id UUID,
  reason_code TEXT NOT NULL CHECK (reason_code IN ('identity','record','projection')),
  at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX tier2_ops_collection_idx
  ON ops.record (collection)
  WHERE deleted_at IS NULL;

CREATE INDEX tier2_ops_embedding_idx
  ON ops.record
  USING hnsw (embedding vector_cosine_ops)
  WITH (m = 16, ef_construction = 64);

CREATE INDEX tier3_projection_collection_idx
  ON ops.projection (collection)
  WHERE revoked_at IS NULL;

ALTER TABLE ops.record ENABLE ROW LEVEL SECURITY;
ALTER TABLE ops.record FORCE ROW LEVEL SECURITY;
ALTER TABLE ops.projection ENABLE ROW LEVEL SECURITY;
ALTER TABLE ops.projection FORCE ROW LEVEL SECURITY;

CREATE POLICY record_select ON ops.record
  FOR SELECT TO zengram_mcp
  USING (
    deleted_at IS NULL
    AND EXISTS (
      SELECT 1 FROM ops.identity i
      JOIN ops.grant g ON g.actor = i.actor
      WHERE i.actor = current_setting('jarvis.actor', true)
        AND i.status = 'active'
        AND g.tier = 'tier2_ops'
        AND g.op = 'read'
    )
  );

CREATE POLICY record_insert ON ops.record
  FOR INSERT TO zengram_mcp
  WITH CHECK (
    written_by = current_setting('jarvis.actor', true)
    AND EXISTS (
      SELECT 1 FROM ops.identity i
      JOIN ops.grant g ON g.actor = i.actor
      WHERE i.actor = current_setting('jarvis.actor', true)
        AND i.status = 'active'
        AND g.tier = 'tier2_ops'
        AND g.op = 'write'
    )
  );

CREATE POLICY record_revoke ON ops.record
  FOR UPDATE TO zengram_mcp
  USING (
    deleted_at IS NULL
    AND EXISTS (
      SELECT 1 FROM ops.identity i
      JOIN ops.grant g ON g.actor = i.actor
      WHERE i.actor = current_setting('jarvis.actor', true)
        AND i.status = 'active'
        AND g.tier = 'tier2_ops'
        AND (
          (g.op = 'revoke_own' AND written_by = i.actor)
          OR g.op = 'revoke_any'
        )
    )
  )
  WITH CHECK (deleted_at IS NOT NULL);

CREATE POLICY projection_select ON ops.projection
  FOR SELECT TO zengram_mcp
  USING (
    revoked_at IS NULL
    AND EXISTS (
      SELECT 1 FROM ops.identity i
      JOIN ops.grant g ON g.actor = i.actor
      WHERE i.actor = current_setting('jarvis.actor', true)
        AND i.status = 'active'
        AND g.tier = 'tier3_public'
        AND g.op = 'read'
    )
  );

CREATE POLICY projection_insert ON ops.projection
  FOR INSERT TO zengram_mcp
  WITH CHECK (
    source_tier = 'tier3_public'
    AND published_by = current_setting('jarvis.actor', true)
    AND EXISTS (
      SELECT 1 FROM ops.identity i
      JOIN ops.grant g ON g.actor = i.actor
      WHERE i.actor = current_setting('jarvis.actor', true)
        AND i.status = 'active'
        AND g.tier = 'tier3_public'
        AND g.op = 'publish'
    )
  );

CREATE POLICY projection_revoke ON ops.projection
  FOR UPDATE TO zengram_mcp
  USING (
    revoked_at IS NULL
    AND EXISTS (
      SELECT 1 FROM ops.identity i
      JOIN ops.grant g ON g.actor = i.actor
      WHERE i.actor = current_setting('jarvis.actor', true)
        AND i.status = 'active'
        AND g.tier = 'tier3_public'
        AND g.op = 'revoke_any'
    )
  )
  WITH CHECK (revoked_at IS NOT NULL);

REVOKE ALL ON ALL TABLES IN SCHEMA ops FROM PUBLIC;
GRANT SELECT, INSERT ON ops.record, ops.projection, ops.idempotency, ops.revocation TO zengram_mcp;
GRANT UPDATE (deleted_at) ON ops.record TO zengram_mcp;
GRANT UPDATE (revoked_at) ON ops.projection TO zengram_mcp;
GRANT SELECT ON ops.identity, ops.grant TO zengram_mcp;

INSERT INTO ops.identity(actor, status) VALUES
  ('jarvis','active'),
  ('jarvis_admin','active'),
  ('claude','active'),
  ('codex','active'),
  ('public_worker','active');

INSERT INTO ops.grant(actor, tier, op) VALUES
  ('jarvis','tier2_ops','read'),
  ('jarvis','tier2_ops','write'),
  ('jarvis','tier2_ops','revoke_own'),
  ('jarvis','tier2_ops','revoke_any'),
  ('jarvis','tier3_public','read'),
  ('jarvis','tier3_public','publish'),
  ('jarvis','tier3_public','revoke_any'),
  ('jarvis_admin','tier2_ops','read'),
  ('jarvis_admin','tier2_ops','write'),
  ('jarvis_admin','tier2_ops','revoke_own'),
  ('jarvis_admin','tier3_public','read'),
  ('claude','tier2_ops','read'),
  ('claude','tier2_ops','write'),
  ('claude','tier2_ops','revoke_own'),
  ('claude','tier3_public','read'),
  ('codex','tier2_ops','read'),
  ('codex','tier2_ops','write'),
  ('codex','tier2_ops','revoke_own'),
  ('codex','tier3_public','read'),
  ('public_worker','tier3_public','read'),
  ('public_worker','tier3_public','publish');
```

Search SQL, parameters only, actor taken from `SET LOCAL jarvis.actor` inside the transaction after `MemoryPolicy.decide` returns allow:

```sql
SELECT id::text, collection, left(body, 240) AS excerpt
FROM ops.record
WHERE collection = $1
  AND deleted_at IS NULL
ORDER BY embedding <=> $2::vector
LIMIT $3;
```

`FixtureOpsStore.search` uses cosine similarity against `embed()` and the same filters. pgvector cosine distance is `<=>`.

`embed(text)` builds 384 bytes from `SHA-256(SHA-256(text) || counter)` for counters 0..11, maps each byte `b` to `(b - 128) / 128`, and divides by the Euclidean norm. Same text, same vector. No torch, no HTTP, no Ollama.

### MCP tool signatures

`hub/memory/mcp_server.py` speaks newline-delimited JSON-RPC 2.0 on stdio. The host passes the actor into the constructor. `initialize` params that contain `actor`, `tier`, `token`, `dsn`, or `authorization` return error `-32602` and the server writes nothing further. `tools/list` returns only tools `Gateway.visible` accepts for that actor. Tier1 names are absent from every list, including `jarvis`. `tools/call` takes the actor from the constructor. An `actor` field inside `arguments` is `-32602`.

Content limits match the gateway: arguments under 8000 bytes, results under 1500 bytes. Search `limit` is an integer from 1 to 5. Excerpts are at most 240 characters. Errors use these messages only: `denied`, `invalid_arguments`, `revoked`, `unavailable`.

```json
{"name":"memory.ops.search","actors":["jarvis","jarvis_admin","claude","codex"],"tier":"tier2_ops","kind":"read","input":{"type":"object","additionalProperties":false,"required":["collection","query","limit"],"properties":{"collection":{"enum":["tasks","code","crm","scheduling"]},"query":{"type":"string","minLength":1,"maxLength":500},"limit":{"type":"integer","minimum":1,"maximum":5}}}}
```

```json
{"name":"memory.ops.upsert","actors":["jarvis","jarvis_admin","claude","codex"],"tier":"tier2_ops","kind":"mutate","input":{"type":"object","additionalProperties":false,"required":["collection","body","idempotency_key"],"properties":{"collection":{"enum":["tasks","code","crm","scheduling"]},"body":{"type":"string","minLength":1,"maxLength":4000},"idempotency_key":{"type":"string","pattern":"^[0-9a-f]{64}$"}}}}
```

Result: `{"id":"<uuid>","body_sha256":"<64 hex>"}`. Same actor, key, and body hash returns the same id. Same key and a different body hash is `denied`.

```json
{"name":"memory.ops.revoke","actors":["jarvis","jarvis_admin","claude","codex"],"tier":"tier2_ops","kind":"mutate","input":{"type":"object","additionalProperties":false,"required":["record_id"],"properties":{"record_id":{"type":"string","minLength":36,"maxLength":36}}}}
```

`jarvis_admin`, `claude`, and `codex` revoke only rows they wrote. `jarvis` may revoke any ops row. A second revoke of the same id returns the stored receipt.

```json
{"name":"memory.public.read","actors":["jarvis","jarvis_admin","claude","codex","public_worker"],"tier":"tier3_public","kind":"read","input":{"type":"object","additionalProperties":false,"required":["collection","limit"],"properties":{"collection":{"enum":["social","clips","outreach_drafts"]},"limit":{"type":"integer","minimum":1,"maximum":5}}}}
```

This reads the projection. Unpublished drafts are omitted.

```json
{"name":"memory.public.write","actors":["public_worker"],"tier":"tier3_public","kind":"mutate","input":{"type":"object","additionalProperties":false,"required":["collection","body","idempotency_key"],"properties":{"collection":{"enum":["social","clips","outreach_drafts"]},"body":{"type":"string","minLength":1,"maxLength":4000},"idempotency_key":{"type":"string","pattern":"^[0-9a-f]{64}$"},"source_tier":{"const":"tier3_public"}}}}
```

```json
{"name":"memory.public.publish","actors":["public_worker","jarvis"],"tier":"tier3_public","kind":"mutate","input":{"type":"object","additionalProperties":false,"required":["draft_id"],"properties":{"draft_id":{"type":"string","minLength":36,"maxLength":36}}}}
```

`jarvis` publishes only a draft that `memory.public.submit` already placed in the sandbox inbox. Submit is local to the sandbox, actor `jarvis`, same body schema, and it is not an ops-store write. `jarvis_admin`, `claude`, and `codex` receive neither `public.write` nor `public.publish` from `tools/list`.

Local tier1 schema `schemas/memory/tier1_record.schema.json` documents `write` input `{category, body}` and is loaded only by `tier1_vault.py`. `mcp_server.py` has no reference to that file.

### Tier 3 container

Add this service to `compose.yaml`. Do not give it `env_file`, `environment`, `volumes`, `secrets`, `ports`, or `networks`.

```yaml
tier3-public:
  profiles: ["disabled"]
  image: jarvis-offline:stage0
  pull_policy: never
  network_mode: none
  read_only: true
  user: "65534:65534"
  cap_drop: [ALL]
  security_opt: ["no-new-privileges:true"]
  tmpfs: ["/work:size=16m,mode=1777"]
  entrypoint: ["/bin/false"]
```

`Tier3Sandbox(root)` confines drafts to `root`. `root` must be a directory the test created under `tmp_path`. Reads of a path outside `root` raise `IntegrationUnavailable`. The sandbox environment passed to a command builder is empty of any name containing `KEY`, `TOKEN`, `SECRET`, `PASSWORD`, or `DSN`. The sandbox object has no method that accepts a DSN, a vault key, or an ops store.

### Stage 2A tests

All of these live in `tests/test_stage2a_memory.py` and use `tmp_path` plus synthetic strings from `tests/fixtures/stage2a/records.json`. Markers such as `MEDICAL_FIXTURE`, `BANK_FIXTURE`, and `TAX_FIXTURE` are obvious fake tokens.

- `test_permission_matrix_every_cell`: one parameterized case per body cell of the matrix, including `unknown` and a revoked `codex`.
- `test_grant_row_without_active_identity_is_deny`.
- `test_ops_upsert_search_and_idempotent_replay`.
- `test_ops_idempotency_key_mismatch_denied`.
- `test_ops_actor_revokes_own_row_only`: `claude` cannot revoke `jarvis`'s row; `jarvis` can.
- `test_revoked_row_absent_from_search`.
- `test_identity_revocation_blocks_next_call_on_same_objects`.
- `test_public_draft_hidden_until_publish`.
- `test_ops_cannot_read_or_write_drafts`.
- `test_public_worker_cannot_touch_ops_or_tier1`.
- `test_tier1_copy_into_public_denied`: tier1 object and a body containing `MEDICAL_FIXTURE` rejected by schema; projection text never contains the fixture.
- `test_tier1_requires_owner_object`: a string `"owner"` is denied.
- `test_tier1_absent_from_mcp_tools_list`: every actor, including `jarvis`.
- `test_mcp_initialize_rejects_client_actor`.
- `test_mcp_call_rejects_actor_argument`.
- `test_zero_retention_free_cloud_denied`: destinations `gemini`, `groq`, `openrouter`, `https://generativelanguage.googleapis.com/`, `https://api.groq.com/`.
- `test_zero_retention_unconfigured_does_not_consume`.
- `test_zero_retention_replay_and_mutation`.
- `test_zero_retention_stub_makes_no_socket_and_omits_body`.
- `test_sql_contract_text`: required tables, both HNSW and collection indexes, `ENABLE ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY`, the five identity inserts, the grant inserts above, `NOLOGIN`, and the absence of `PASSWORD`, `postgres://`, `tier1`, and `medical`.
- `test_compose_tier3_has_no_credentials`: parse `compose.yaml` and assert the keys listed above. Assert `public-worker` is unchanged.
- `test_import_and_policy_open_no_socket`: patch `socket.socket` and `socket.create_connection` before use.
- `test_router_call_count_is_zero`.
- `test_audit_lines_have_fixed_keys_only`.
- `test_stage1_read_tool_without_actors_still_runs`: one local read tool through `Tools` on a temp store, no `actors` field.

`docs/TESTING.md` gains this paragraph:

> Stage 2A memory tests are offline and use the in-memory ops fixture, a temp Tier 1 vault, and the Tier 3 policy object. They do not connect to Postgres, pull an image, or call a model. `hub/memory/sql/tier2_ops.sql` is the Zengram contract and is checked as text. `JARVIS_ZENGRAM_ENABLE=1` is required before any loopback DSN is attempted and is unset in the gate. `resolve()` remains unavailable for the memory slot.

### Stage 2A acceptance

Codex is done with 2A when every item below is true:

- `npm.cmd test` passes from the repo root with `RUN_LIVE_EVALS` unset.
- The new tests pass inside that gate. Stage 1 test files are unchanged in their assertions.
- `git diff -- evals` is empty.
- `config/jarvis.toml` remains Stage "1A" with all providers disabled; the example config retains disabled slots.
- `rg` over `hub/memory` finds no `postgres://`, no `PASSWORD`, no `api_key`, and no import of `urllib`, `httpx`, `requests`, `socket`, `psycopg`, or `openai`. `zengram.py` may contain the string `psycopg` only inside the opted-in connect function that raises before use when the driver or the flag is missing. Prefer a local import in that function.
- A revoked actor fails on the next call without reconstructing `MemoryPolicy`.
- Tier 1 plaintext is absent from the vault file, the ops fixture, the projection, the sandbox root, and the audit log.
- The stage stops. No Stage 2B files yet.

## Stage 2B — devices and briefing sources

Start only after Stage 2A is committed and Owner has approved 2B. Do not redesign the memory policy. Device state is local SQLite. It is not written to Zengram, tier1, or the public sandbox.

### Files

Create:

| Path | Responsibility |
| --- | --- |
| `hub/devices/__init__.py` | Exports `Registry`. Import starts nothing. |
| `hub/devices/policy.py` | Class to permission and command allow-lists. |
| `hub/devices/registry.py` | Pair, revoke, read, command. Uses Stage 1 approvals. |
| `hub/devices/pairing.py` | Opt-in advertisement intake. No socket at import. |
| `hub/devices/alerts.py` | `home_alert_labels(registry, now) -> list[str]`. |
| `hub/devices/bridges/__init__.py` | Empty export. |
| `hub/devices/bridges/mdns.py` | Pure advertisement parser for `_jarvis-device._tcp.local.`. |
| `hub/devices/bridges/home_assistant.py` | Map a fixture entity dict to an advertisement. |
| `hub/devices/bridges/matter.py` | Map a fixture commission dict to an advertisement. Store passcode hash only. |
| `hub/devices/bridges/mqtt.py` | Map a fixture message on an allow-listed topic to a reading or a command request. |
| `hub/memory/tier1_briefing.py` | Adapter with `read_briefing(authority)` for the existing briefing. |
| `schemas/devices/advertisement.schema.json` | Pairing input. |
| `schemas/devices/device.schema.json` | Stored record. |
| `schemas/devices/command.schema.json` | Command input. |
| `schemas/devices/pairing_grant.schema.json` | Approval payload. |
| `tests/test_stage2b_devices.py` | Stale, spoof, deny, approval, bridge fixtures. |
| `tests/test_stage2b_briefing.py` | Vault labels and home alerts through `Briefing`. |

Edit `scripts/verify_git_contents.py` and append a Stage 2B paragraph to `docs/TESTING.md`. Do not edit `hub/dashboard.py` unless a test proves the existing sections drop the new lists. They render `data["private"]` and `data["home_alerts"]` already.

### Device classes

The class fixes the permission. The owner cannot store a lock as `safe_control`.

| Class | Permission | Commands |
| --- | --- | --- |
| `sensor` | `read_only` | `status` |
| `appliance` | `read_only` | `status` |
| `light` | `safe_control` | `status`, `on`, `off` |
| `timer` | `safe_control` | `status`, `set_timer` with `seconds` integer 1..86400 |
| `lock` | `approval_required` | `status`, `lock`, `unlock` |
| `garage` | `approval_required` | `status`, `open`, `close` |
| `thermostat` | `approval_required` | `status`, `set_heat` with `celsius` integer 15..30 |
| `messaging` | `approval_required` | `status`, `send` |
| `spending` | `approval_required` | `status`, `spend` |

`status` is `read_only` on every class. A state-changing command outside the class list is deny. `safe_control` commands do not call `Approvals.consume`. `approval_required` state changes do.

Kind on the `Action` for those changes: `lock`, `garage`, and `thermostat` use `sensitive_device`; `messaging` uses `send`; `spending` uses `spend`. Pairing uses `sensitive_device`. All of those kinds are already in `SENSITIVE`.

### JSON schemas

Advertisement (`schemas/devices/advertisement.schema.json`):

```json
{"type":"object","additionalProperties":false,"required":["name","fingerprint","device_class","host","port","source"],"properties":{"name":{"type":"string","minLength":1,"maxLength":80},"fingerprint":{"type":"string","pattern":"^[0-9a-f]{64}$"},"device_class":{"enum":["sensor","appliance","light","timer","lock","garage","thermostat","messaging","spending"]},"host":{"type":"string","minLength":1,"maxLength":253},"port":{"type":"integer","minimum":1,"maximum":65535},"source":{"enum":["mdns","home_assistant","matter","mqtt"]}}}
```

Stored device (`schemas/devices/device.schema.json`):

```json
{"type":"object","additionalProperties":false,"required":["id","name","fingerprint","device_class","permission","status","last_seen","source"],"properties":{"id":{"type":"string","pattern":"^[0-9a-f]{32}$"},"name":{"type":"string"},"fingerprint":{"type":"string","pattern":"^[0-9a-f]{64}$"},"device_class":{"enum":["sensor","appliance","light","timer","lock","garage","thermostat","messaging","spending"]},"permission":{"enum":["read_only","safe_control","approval_required"]},"status":{"enum":["active","stale","revoked"]},"last_seen":{"type":"number"},"source":{"enum":["mdns","home_assistant","matter","mqtt"]}}}
```

Command (`schemas/devices/command.schema.json`):

```json
{"type":"object","additionalProperties":false,"required":["device_id","fingerprint","command","params"],"properties":{"device_id":{"type":"string","pattern":"^[0-9a-f]{32}$"},"fingerprint":{"type":"string","pattern":"^[0-9a-f]{64}$"},"command":{"enum":["status","on","off","set_timer","lock","unlock","open","close","set_heat","send","spend"]},"params":{"type":"object","additionalProperties":false,"properties":{"seconds":{"type":"integer","minimum":1,"maximum":86400},"celsius":{"type":"integer","minimum":15,"maximum":30},"destination":{"type":"string","minLength":1,"maxLength":200},"body":{"type":"string","minLength":1,"maxLength":400},"amount_cents":{"type":"integer","minimum":1,"maximum":100000},"currency":{"enum":["USD"]}}}}}
```

`params` must be exactly the fields that command needs, and empty for commands that take none. Unknown param keys are deny.

Pairing grant payload (`schemas/devices/pairing_grant.schema.json`) is the advertisement plus `"permission"` copied from the class table. `Action.payload_hash` is `digest` of that object. `Action.destination` is `pair:<fingerprint>`. `Action.tool` is `devices.pair`. `Action.actor` is `jarvis`. `Action.tier` is `tier2_ops`.

### Pairing and revocation

Discovery is off until `Registry.enable_pairing(authority)` succeeds. The flag lives in SQLite table `device_meta(singleton INTEGER PRIMARY KEY CHECK (singleton=1), pairing INTEGER NOT NULL CHECK (pairing IN (0,1)))`. Default 0. Disable with `disable_pairing(authority)`, which the owner can call at any time. While pairing is off, advertisements are denied and existing active devices still accept commands.

Flow:

1. Owner calls `enable_pairing(authority)`.
2. A bridge returns one advertisement dict. `pairing.admit(ad)` checks the schema, then the source address rules, then returns the advertisement. It does not insert a device.
3. Host builds an `Action` bound to that advertisement and the owner calls `approvals.issue`.
4. `Registry.commit_pair(authority, action, approval_id, advertisement)` calls `approvals.consume` in the store transaction and inserts the device as `active` with `last_seen = clock()`. The pairing secret, Matter passcode, and MQTT password are not columns. Matter stores `passcode_sha256` only when the bridge is asked to verify a fixture code, and that hash is compared with `compare_digest`.
5. A second commit of the same action id is deny.
6. `Registry.revoke(authority, device_id)` requires the owner, sets `status=revoked`, and appends `device_revocation(id, device_id, at)`. Later advertisements for that fingerprint do not clear `revoked`. A new device id requires a new pairing approval. The old row stays revoked.

Address rules in `pairing.admit`:

- `mdns`: host is an IP in `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, or `fe80::/10`. Service type is `_jarvis-device._tcp.local.`. TXT keys are only `id`, `fp`, and `class`.
- `home_assistant`: host is `127.0.0.1` or `homeassistant.local`, and the bridge receives a dict rather than opening HTTP.
- `matter`: host is a LAN IP as above. The commission fixture may include `passcode` in memory for the hash step. The stored advertisement that reaches `commit_pair` has no `passcode` key.
- `mqtt`: host is `127.0.0.1`. State topic is exactly `jarvis/devices/<fingerprint>/state`. Command topic is exactly `jarvis/devices/<fingerprint>/cmd`. Any other topic is deny.

`mdns.browse()` raises `IntegrationUnavailable` with message `mdns browsing disabled`. Tests call `mdns.parse(fixture)` only. No module opens a socket. A live browse is outside Stage 2B.

Stale rule: `last_seen + 300 < clock` marks the device `stale` on the next read or command, and that call is deny with reason `stale`. An advertisement with the same fingerprint and device id refreshes `last_seen` and sets `active` only when the current status is `active` or `stale`. It does not refresh `revoked`. A matching name with a different fingerprint is deny with reason `spoofed_identity` and does not change `last_seen`.

### Command guard

`Registry.command(actor, request, approval_id=None)`:

- Actor must be `jarvis`. `public_worker`, `jarvis_admin`, `claude`, `codex`, and `unknown` are deny. Device tools are not in the memory MCP list.
- `gateway.checkpoint()` so an emergency stop denies the command.
- Screen the request with `Firewall.screen(Source.TOOL, request)`.
- Load the device. Missing id is deny. Fingerprint mismatch is `spoofed_identity`.
- Apply the stale rule before the command.
- `revoked` is deny.
- `status` on an `active` device returns `{"state":"ok","device_class":"...","permission":"..."}` with no fingerprint in the result.
- `safe_control` commands on `light` and `timer` run and write an `actions` receipt. Idempotent replay returns it.
- `approval_required` mutations call `approvals.consume` with destination `device:<fingerprint>`, tool `devices.command`, kind from the class table, and `payload_hash = digest(request)`. The request includes the fingerprint, so a swapped command fails the binding.
- Results and audit lines omit passcodes, topics' payload secrets, and tier1 text.

SQLite tables on the Stage 1 store connection, created by the registry:

```sql
CREATE TABLE IF NOT EXISTS device (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  fingerprint TEXT NOT NULL UNIQUE,
  device_class TEXT NOT NULL,
  permission TEXT NOT NULL,
  status TEXT NOT NULL,
  last_seen REAL NOT NULL,
  source TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS device_revocation (
  id TEXT PRIMARY KEY,
  device_id TEXT NOT NULL,
  at REAL NOT NULL
);
```

### Bridges

Each bridge module exposes `to_advertisement(fixture: dict) -> dict` and nothing else that connects. `home_assistant.to_advertisement` reads `entity_id`, `state`, and `attributes.fingerprint` from the fixture. `matter.to_advertisement` hashes `passcode` and drops it. `mqtt.to_reading` accepts `{topic, payload}` and returns a status dict for the state topic. `mqtt.to_command` returns a command dict for the command topic and does not execute it. Execution stays in `Registry.command`.

### Briefing wire

`hub/memory/tier1_briefing.py` class `Tier1BriefingSource`:

- `read_briefing(authority)` calls `vault.list_labels` and reads only records the vault marks as briefing-visible.
- Write path for those rows: `Tier1Vault.write` gains an optional local tag argument `briefing: "reminder" | "medication" | None`. Default `None`.
- Tag `medication` on category `medication` supplies `medication_alerts`.
- Tag `reminder` on category `sensitive` supplies `reminders`.
- Categories `medical`, `banking`, and `tax`, and untagged `sensitive` rows, contribute no strings. They may contribute nothing at all to this dict. Do not add counts of banking or tax.
- Return shape matches `LocalBriefingVault.read_briefing`: `{"reminders": [str, ...], "medication_alerts": [str, ...]}`.

`hub/devices/alerts.py` `home_alert_labels(registry, now)` returns short strings:

- `"stale:<device_id>"` for stale devices
- `"revoked:<device_id>"` for revoked devices
- `"approval_required:<device_id>"` for active locks, garage, thermostat, messaging, and spending devices

No names that were taken from unsanitized network text beyond the stored 80-character name, and no fingerprints. If the callable is passed to `Briefing`, an empty registry returns `[]`. Leaving `home_alerts=None` still yields `["Home adapter unavailable"]` so Stage 1B-2 behavior stays.

`scripts/start_dashboard.py` stays on fresh isolated state. It does not grow a path to a live vault in this stage. Tests construct `Briefing(hub, settings, private_vault=Tier1BriefingSource(...), home_alerts=lambda: home_alert_labels(...))` with temp files and the owner object.

### Stage 2B tests

`tests/test_stage2b_devices.py`:

- `test_class_permission_is_fixed`: pairing a `lock` stores `approval_required`. A caller-supplied permission of `safe_control` on a lock is deny.
- `test_read_only_rejects_on`: `sensor` and `appliance`.
- `test_safe_control_light_on_and_timer`: no approval row is consumed.
- `test_lock_garage_thermostat_require_bound_approval`.
- `test_messaging_uses_send_and_spending_uses_spend`.
- `test_approval_replay_denied`.
- `test_approval_mutation_denied`: same approval id, `unlock` swapped to `lock`, or fingerprint swapped.
- `test_spoofed_fingerprint_denied`: matching device id, different fingerprint, `last_seen` unchanged.
- `test_stale_device_denies_status_and_command`: clock advanced 301 seconds.
- `test_fresh_advertisement_clears_stale_only`: same fingerprint. A revoked device stays revoked.
- `test_revoked_device_denies_commands`.
- `test_pairing_off_rejects_advertisement`.
- `test_pairing_approval_replay_denied`.
- `test_non_lan_mdns_rejected`: `8.8.8.8`, `1.1.1.1`, and a public IPv6 address.
- `test_mdns_browse_is_unavailable`.
- `test_matter_passcode_not_stored`: raw code absent from SQLite bytes.
- `test_mqtt_rejects_unlisted_topic`.
- `test_public_and_ops_actors_denied`.
- `test_emergency_stop_denies_command`.
- `test_import_opens_no_socket`.

`tests/test_stage2b_briefing.py`:

- `test_briefing_shows_medication_and_reminder`.
- `test_briefing_omits_banking_tax_and_medical_bodies`: those fixture tokens are absent from `snapshot` JSON.
- `test_home_alerts_list_stale_and_approval_devices`.
- `test_missing_adapters_keep_stage1_unavailable_strings`.
- `test_dashboard_render_contains_alert_text`: call `hub.dashboard.render` on the snapshot and assert the medication string and a stale label are in the HTML, escaped.

`docs/TESTING.md` gains:

> Stage 2B device tests use fixture advertisements and the Stage 1 approval store. They do not browse mDNS, connect to Home Assistant, commission Matter, or open an MQTT socket. Briefing tests pass `Tier1BriefingSource` and `home_alert_labels` into the existing `Briefing` constructor. The dashboard launcher stays on isolated state.

### Stage 2B acceptance

- `npm.cmd test` passes, including Stage 2A tests, with `RUN_LIVE_EVALS` unset.
- `evals/` is unchanged. Config slots stay `disabled`. `resolve()` still raises.
- Live vault paths, `phone.key`, and `auth.json` are unopened. Tests use `tmp_path`.
- Spoof, stale, revoked, unpaired, and wrong-class commands fail closed.
- A lock, garage door, thermostat change, message, and spend each require a distinct one-use `Action` and fail if that grant is replayed or mutated.
- The briefing snapshot shows synthetic medication and reminder text, shows home alert labels, and contains no banking, tax, or medical fixture body.
- `scripts/start_dashboard.py` still serves only `127.0.0.1` when a person starts it, and the gate does not start it.
- The stage stops for Owner. Stage 3 computer control is out of scope.

## Working rules for both stages

- One stage per commit. Review the diff. Record failures. Prove rollback by reverting that commit. Additive SQLite tables may remain; Stage 1 code ignores them.
- Follow `AGENTS.md` backups and the source allowlist. No new dependency, no model download, no Docker pull.
- Hardware budget stays the Stage 1 heavy-job cap. Do not change `OLLAMA_NUM_PARALLEL`, context length, or `hub/resources.py` for embeddings. The local GPU is not an embedding device in this stage.
- Synthetic fixtures only. Real medication names, account numbers, and tax identifiers do not belong in git.
- A failing test stays a failure. Do not edit sealed assertions to match a new behavior.

## Out of scope

Stage 3 desktop and remote control, Stage 4 media, Stage 5 revenue, live Zengram enablement, live device commissioning, WAN listeners, Tailscale, paid or free model calls, and any change that makes `resolve()` return an adapter.
