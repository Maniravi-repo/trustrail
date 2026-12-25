CREATE TABLE mandate_idempotency (
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  idempotency_key VARCHAR(150) NOT NULL,
  request_hash CHAR(64) NOT NULL,
  mandate_id UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, idempotency_key),
  FOREIGN KEY (tenant_id, mandate_id) REFERENCES mandates(tenant_id, id),
  CHECK (request_hash ~ '^[0-9a-f]{64}$')
);

CREATE TABLE webauthn_credentials (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  user_id UUID NOT NULL,
  credential_id VARCHAR(1024) NOT NULL,
  public_key_cose TEXT NOT NULL,
  signature_count BIGINT NOT NULL DEFAULT 0 CHECK (signature_count >= 0),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_used_at TIMESTAMPTZ,
  FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id),
  UNIQUE (tenant_id, credential_id),
  UNIQUE (tenant_id, id)
);

CREATE INDEX ix_webauthn_credentials_user ON webauthn_credentials(tenant_id, user_id);

CREATE TABLE webauthn_challenges (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  user_id UUID NOT NULL,
  purpose VARCHAR(30) NOT NULL CHECK (purpose IN ('CREDENTIAL_REGISTRATION','MANDATE_APPROVAL')),
  resource_id UUID,
  request_json TEXT NOT NULL,
  payload_hash CHAR(64),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id),
  FOREIGN KEY (tenant_id, resource_id) REFERENCES mandates(tenant_id, id),
  CHECK (expires_at > created_at),
  CHECK (
    (purpose = 'CREDENTIAL_REGISTRATION' AND resource_id IS NULL AND payload_hash IS NULL)
    OR
    (purpose = 'MANDATE_APPROVAL' AND resource_id IS NOT NULL AND payload_hash ~ '^[0-9a-f]{64}$')
  )
);

ALTER TABLE mandate_idempotency ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_mandate_idempotency ON mandate_idempotency
  USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);

ALTER TABLE webauthn_credentials ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_webauthn_credentials ON webauthn_credentials
  USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);

ALTER TABLE webauthn_challenges ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_webauthn_challenges ON webauthn_challenges
  USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
