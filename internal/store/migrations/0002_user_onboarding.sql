-- User provisioning and onboarding lifecycle.
-- Users start as invited, become onboarding after first Access login, and become
-- active once they have registered at least one passkey and finished onboarding.
-- Active users without a passkey are moved back to onboarding.
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_status_check;
ALTER TABLE users ADD CONSTRAINT users_status_check CHECK (status IN ('invited', 'onboarding', 'active', 'suspended'));
ALTER TABLE users ADD COLUMN IF NOT EXISTS passkey_verified_at BIGINT NOT NULL DEFAULT 0;
UPDATE users SET status = 'onboarding'
  WHERE status = 'active'
    AND NOT EXISTS (SELECT 1 FROM user_passkeys p WHERE p.user_id = users.id);
