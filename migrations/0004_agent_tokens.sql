CREATE TABLE IF NOT EXISTS agent_login_requests (
  id TEXT PRIMARY KEY,
  label TEXT NOT NULL,
  requester_ip TEXT NOT NULL,
  poll_token_hash TEXT NOT NULL,
  ttl_days INTEGER NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'delivered', 'expired')),
  user_id TEXT,
  email TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  approved_at INTEGER,
  delivery_expires_at INTEGER,
  delivered_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_agent_login_expires ON agent_login_requests(expires_at);

CREATE TABLE IF NOT EXISTS agent_tokens (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  label TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_agent_tokens_user ON agent_tokens(user_id);
