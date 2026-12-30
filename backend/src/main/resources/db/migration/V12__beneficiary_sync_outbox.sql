-- V12: Phase 4 transactional beneficiary-sync outbox for durable,
-- acknowledged, retryable control-plane-to-gateway beneficiary state sync.

CREATE TABLE beneficiary_sync_outbox (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  gateway_id VARCHAR(150) NOT NULL,
  endpoint_url TEXT NOT NULL,
  supplier_id UUID NOT NULL,
  bank_account_id UUID NOT NULL,
  account_fingerprint VARCHAR(256) NOT NULL,
  account_version INT NOT NULL CHECK (account_version > 0),
  status VARCHAR(20) NOT NULL CHECK (status IN ('ACTIVE', 'PENDING', 'REVOKED')),
  activates_at_epoch_seconds BIGINT NOT NULL DEFAULT 0 CHECK (activates_at_epoch_seconds >= 0),
  updated_at_epoch_seconds BIGINT NOT NULL CHECK (updated_at_epoch_seconds >= 0),
  sync_status VARCHAR(20) NOT NULL DEFAULT 'PENDING' CHECK (sync_status IN ('PENDING', 'SENT', 'DEAD_LETTER')),
  attempts INT NOT NULL DEFAULT 0,
  max_attempts INT NOT NULL DEFAULT 8 CHECK (max_attempts > 0),
  next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_error TEXT,
  acknowledged_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, gateway_id, bank_account_id, account_version, status)
);

CREATE INDEX ix_beneficiary_sync_outbox_pending
  ON beneficiary_sync_outbox(tenant_id, sync_status, next_attempt_at ASC)
  WHERE sync_status = 'PENDING';

CREATE INDEX ix_beneficiary_sync_outbox_account
  ON beneficiary_sync_outbox(tenant_id, bank_account_id, account_version, status);

ALTER TABLE beneficiary_sync_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE beneficiary_sync_outbox FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_beneficiary_sync_outbox ON beneficiary_sync_outbox
  USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
