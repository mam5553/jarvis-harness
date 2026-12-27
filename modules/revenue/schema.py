"""Additive Stage 5A and 5B tables in the isolated store."""


def ensure(store):
    with store.transaction() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS leads (
          id TEXT PRIMARY KEY CHECK (length(id)=32),
          source TEXT NOT NULL CHECK (source IN ('playwright_audit','outscraper_fixture','manual')),
          business_name TEXT NOT NULL CHECK (length(business_name) BETWEEN 1 AND 120),
          contact_email TEXT,
          contact_phone TEXT,
          relationship TEXT NOT NULL CHECK (relationship IN ('unknown','unknown_scraped','warm')),
          status TEXT NOT NULL CHECK (status IN ('new','suppressed','do_not_contact')),
          tier TEXT NOT NULL CHECK (tier='tier2_ops'),
          body_sha256 TEXT NOT NULL CHECK (length(body_sha256)=64),
          created REAL NOT NULL
        )""")
        db.execute("""CREATE TABLE IF NOT EXISTS suppression (
          email TEXT PRIMARY KEY,
          reason_code TEXT NOT NULL CHECK (reason_code IN ('unsubscribe','owner','bounce')),
          at REAL NOT NULL
        )""")
        db.execute("""CREATE TABLE IF NOT EXISTS outreach_drafts (
          id TEXT PRIMARY KEY CHECK (length(id)=32),
          lead_id TEXT NOT NULL,
          channel TEXT NOT NULL CHECK (channel='email_b2b'),
          template_id TEXT NOT NULL CHECK (template_id IN ('warm_intro_v1','warm_followup_v1')),
          subject TEXT NOT NULL CHECK (length(subject) BETWEEN 1 AND 120),
          body TEXT NOT NULL CHECK (length(body) BETWEEN 1 AND 4000),
          postal_json TEXT NOT NULL,
          unsubscribe_token TEXT NOT NULL,
          status TEXT NOT NULL CHECK (status IN ('draft','pending_approval','approved_unsent','suppressed','rejected')),
          payload_hash TEXT NOT NULL,
          created REAL NOT NULL
        )""")
        db.execute("""CREATE TABLE IF NOT EXISTS clients (
  id TEXT PRIMARY KEY CHECK (length(id)=32),
  legal_name TEXT NOT NULL CHECK (length(legal_name) BETWEEN 1 AND 120),
  status TEXT NOT NULL CHECK (status IN ('prospect','active','closed')),
  created REAL NOT NULL
)""")
        db.execute("""CREATE TABLE IF NOT EXISTS deliverables (
  id TEXT PRIMARY KEY CHECK (length(id)=32),
  client_id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('white_label','audit','media','mentorship_notes')),
  status TEXT NOT NULL CHECK (status IN ('draft','ready','approved_unsent')),
  artifact_sha256 TEXT NOT NULL CHECK (length(artifact_sha256)=64),
  tier TEXT NOT NULL CHECK (tier='tier2_ops')
)""")
        db.execute("""CREATE TABLE IF NOT EXISTS revenue_ledger (
  id TEXT PRIMARY KEY CHECK (length(id)=32),
  client_id TEXT,
  kind TEXT NOT NULL CHECK (kind IN ('collected','refund','proposal')),
  amount_cents INTEGER NOT NULL CHECK (amount_cents>0),
  currency TEXT NOT NULL CHECK (currency='USD'),
  external_ref TEXT UNIQUE,
  debt_bps INTEGER,
  upgrade_bps INTEGER,
  debt_cents INTEGER,
  upgrade_cents INTEGER,
  executed INTEGER NOT NULL DEFAULT 0 CHECK (executed=0),
  created REAL NOT NULL
)""")
        db.execute("""CREATE TABLE IF NOT EXISTS voice_vendor_config (
  id TEXT PRIMARY KEY CHECK (id='after_hours'),
  provider TEXT NOT NULL CHECK (provider IN ('retell','vapi')),
  mode TEXT NOT NULL CHECK (mode='after_hours'),
  handler TEXT NOT NULL CHECK (handler='hosted_vendor'),
  script_id TEXT NOT NULL CHECK (length(script_id) BETWEEN 1 AND 64),
  secret_slot TEXT NOT NULL CHECK (secret_slot='vault:voice_vendor')
)""")
