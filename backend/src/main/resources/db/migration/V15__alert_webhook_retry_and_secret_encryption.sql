-- V15: Bounded retry/dead-letter delivery for security_alerts and encrypted,
-- mandatory HMAC signing secrets for tenant_alert_webhooks.

ALTER TABLE security_alerts
  ADD COLUMN IF NOT EXISTS attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  ADD COLUMN IF NOT EXISTS max_attempts INTEGER NOT NULL DEFAULT 8 CHECK (max_attempts > 0),
  ADD COLUMN IF NOT EXISTS next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  ADD COLUMN IF NOT EXISTS last_error TEXT,
  ADD COLUMN IF NOT EXISTS sent_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS dead_lettered_at TIMESTAMPTZ;

ALTER TABLE security_alerts
  DROP CONSTRAINT IF EXISTS security_alerts_status_check;

ALTER TABLE security_alerts
  ADD CONSTRAINT security_alerts_status_check
  CHECK (status IN ('QUEUED', 'SENT', 'FAILED', 'DEAD_LETTER'));

CREATE INDEX IF NOT EXISTS ix_security_alerts_retry
  ON security_alerts (tenant_id, status, next_attempt_at)
  WHERE status = 'QUEUED' AND channel = 'WEBHOOK';

-- Replace plaintext hmac_secret with AES-256-GCM ciphertext (enc:v1:<iv>:<ct>)
-- and disallow blank/unsigned webhook configurations.
ALTER TABLE tenant_alert_webhooks
  RENAME COLUMN hmac_secret TO hmac_secret_ciphertext;

DELETE FROM tenant_alert_webhooks
  WHERE hmac_secret_ciphertext IS NULL OR hmac_secret_ciphertext NOT LIKE 'enc:v1:%';

ALTER TABLE tenant_alert_webhooks
  ALTER COLUMN hmac_secret_ciphertext SET NOT NULL;

ALTER TABLE tenant_alert_webhooks
  DROP CONSTRAINT IF EXISTS chk_tenant_alert_webhooks_ciphertext;

ALTER TABLE tenant_alert_webhooks
  ADD CONSTRAINT chk_tenant_alert_webhooks_ciphertext
  CHECK (hmac_secret_ciphertext LIKE 'enc:v1:%' AND length(hmac_secret_ciphertext) > 32);
