-- High-assurance incremental controls (Round 3: TR-001, TR-002, TR-003, TR-004)

ALTER TABLE supplier_bank_accounts
  ADD COLUMN account_version INTEGER NOT NULL DEFAULT 1 CHECK (account_version > 0),
  ADD COLUMN fingerprint_key_id VARCHAR(100) NOT NULL DEFAULT 'hmac-v1',
  ADD COLUMN fingerprint_algorithm VARCHAR(40) NOT NULL DEFAULT 'HMAC-SHA-256',
  ADD COLUMN created_by UUID,
  ADD COLUMN activates_at TIMESTAMPTZ,
  ADD CONSTRAINT fk_supplier_bank_account_creator
    FOREIGN KEY (tenant_id, created_by) REFERENCES users(tenant_id, id);

ALTER TABLE mandates
  ADD COLUMN version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0);

ALTER TABLE authorization_requests
  ADD COLUMN normalized_invoice_ref VARCHAR(150);

CREATE INDEX ix_auth_supplier_currency_created
  ON authorization_requests(tenant_id, supplier_id, currency, created_at DESC);

CREATE INDEX ix_auth_norm_invoice
  ON authorization_requests(tenant_id, supplier_id, normalized_invoice_ref)
  WHERE normalized_invoice_ref IS NOT NULL;

CREATE TABLE webauthn_enrollment_grants (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  user_id UUID NOT NULL,
  grant_token_hash CHAR(64) NOT NULL,
  issued_by UUID NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id),
  FOREIGN KEY (tenant_id, issued_by) REFERENCES users(tenant_id, id),
  UNIQUE (tenant_id, grant_token_hash),
  CHECK (expires_at > created_at),
  CHECK (issued_by <> user_id),
  CHECK (grant_token_hash ~ '^[0-9a-f]{64}$')
);

ALTER TABLE webauthn_enrollment_grants ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_webauthn_enrollment_grants ON webauthn_enrollment_grants
  USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
