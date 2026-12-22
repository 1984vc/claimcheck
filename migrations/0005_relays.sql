-- Standalone relay identities. The vault stores only a SHA-256 hash of each
-- relay token; the plaintext token is shown once in the admin UI when created
-- or rotated. Shared vault secrets are not accepted for relay authorization.

CREATE TABLE IF NOT EXISTS relays (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  secret_hash TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
  created_at INTEGER NOT NULL,
  created_by TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  last_used_at INTEGER,
  revoked_at INTEGER,
  revoked_by TEXT
);

CREATE INDEX IF NOT EXISTS idx_relays_status ON relays(status);
