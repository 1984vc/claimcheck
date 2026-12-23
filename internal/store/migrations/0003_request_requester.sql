-- Bind each access request to the human account whose agent token created it.
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS requested_by_user_id TEXT;
CREATE INDEX IF NOT EXISTS idx_sessions_requester ON sessions(requested_by_user_id);
