-- Allow passkey-management assertion challenges (add/remove passkeys).
-- SQLite cannot alter a CHECK constraint in place, so rebuild the table.

CREATE TABLE passkey_challenges_new (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  purpose TEXT NOT NULL CHECK (purpose IN ('register', 'approve', 'manage')),
  request_id TEXT,
  connection_id TEXT,
  challenge TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  created_at INTEGER NOT NULL
);

INSERT INTO passkey_challenges_new
  (id, user_id, purpose, request_id, connection_id, challenge, expires_at, used_at, created_at)
  SELECT id, user_id, purpose, request_id, connection_id, challenge, expires_at, used_at, created_at
  FROM passkey_challenges;

DROP TABLE passkey_challenges;
ALTER TABLE passkey_challenges_new RENAME TO passkey_challenges;
CREATE INDEX IF NOT EXISTS idx_passkey_challenges_user ON passkey_challenges(user_id);
