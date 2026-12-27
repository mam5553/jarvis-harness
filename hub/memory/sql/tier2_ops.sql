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
  record_id UUID NOT NULL REFERENCES ops.record(id),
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
    deleted_at IS NULL
    AND written_by = current_setting('jarvis.actor', true)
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
    revoked_at IS NULL
    AND source_tier = 'tier3_public'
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

-- Host sets jarvis.actor from authenticated transport within the transaction.
-- LATENT CONTRACT, NOT FOR PRODUCTION ENABLEMENT: jarvis.actor is a
-- caller-settable session GUC. Any session that can SET it could claim
-- another actor. Before live enablement, bind actor identity to per-actor
-- Postgres roles (current_user) instead of this mutable GUC. The ops store
-- that would use this schema is disabled.
-- The MCP role has no identity-management permission.
ALTER TABLE ops.idempotency ENABLE ROW LEVEL SECURITY;
ALTER TABLE ops.idempotency FORCE ROW LEVEL SECURITY;
CREATE POLICY idempotency_actor ON ops.idempotency
  FOR ALL TO zengram_mcp
  USING (
    actor = current_setting('jarvis.actor', true)
    AND EXISTS (SELECT 1 FROM ops.identity i JOIN ops.grant g ON i.actor = g.actor
      WHERE i.actor = ops.idempotency.actor AND i.status = 'active'
      AND g.tier = 'tier2_ops' AND g.op = 'write')
  )
  WITH CHECK (
    actor = current_setting('jarvis.actor', true)
    AND EXISTS (SELECT 1 FROM ops.identity i JOIN ops.grant g ON i.actor = g.actor
      WHERE i.actor = ops.idempotency.actor AND i.status = 'active'
      AND g.tier = 'tier2_ops' AND g.op = 'write')
    AND EXISTS (SELECT 1 FROM ops.record r
      WHERE r.id = record_id AND r.written_by = actor
        AND r.body_sha256 = ops.idempotency.body_sha256)
  );
-- Revocation ledger writes belong to the trusted owner transaction.
REVOKE ALL ON ALL TABLES IN SCHEMA ops FROM PUBLIC;
GRANT SELECT, INSERT ON ops.record, ops.projection, ops.idempotency TO zengram_mcp;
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

-- Parameterized search contract inside the host-bound transaction:
-- SELECT id::text, collection, left(body, 240) AS excerpt FROM ops.record
-- WHERE collection = $1 AND deleted_at IS NULL
-- ORDER BY embedding <=> $2::vector LIMIT $3;
