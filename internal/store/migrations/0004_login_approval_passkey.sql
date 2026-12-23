-- Bind agent login approval to a passkey challenge and store the glanceable
-- confirmation code shown on the login approval card.
ALTER TABLE passkey_challenges DROP CONSTRAINT IF EXISTS passkey_challenges_purpose_check;
ALTER TABLE passkey_challenges ADD CONSTRAINT passkey_challenges_purpose_check CHECK (purpose IN ('register', 'approve', 'manage', 'login_approve'));
ALTER TABLE agent_login_requests ADD COLUMN IF NOT EXISTS code TEXT NOT NULL DEFAULT '';
