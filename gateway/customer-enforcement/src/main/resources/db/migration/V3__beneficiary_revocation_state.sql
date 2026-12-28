-- V3: Durable control-plane-synced beneficiary bank-account state for immediate
-- revocation and change enforcement across multi-node HA gateways.

CREATE TABLE gateway_beneficiary_state (
  tenant_id VARCHAR(150) NOT NULL,
  bank_account_id VARCHAR(150) NOT NULL,
  supplier_id VARCHAR(150) NOT NULL,
  account_fingerprint VARCHAR(256) NOT NULL,
  account_version INT NOT NULL CHECK (account_version > 0),
  status VARCHAR(20) NOT NULL CHECK (status IN ('ACTIVE', 'PENDING', 'REVOKED')),
  updated_at_epoch_seconds BIGINT NOT NULL CHECK (updated_at_epoch_seconds >= 0),
  synced_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, bank_account_id)
);

CREATE INDEX ix_gateway_beneficiary_supplier
  ON gateway_beneficiary_state(tenant_id, supplier_id);
