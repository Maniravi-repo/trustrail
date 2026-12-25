ALTER TABLE authorization_requests
  ADD COLUMN integration_id VARCHAR(150),
  ADD COLUMN requested_by UUID,
  ADD CONSTRAINT fk_authorization_request_user
    FOREIGN KEY (tenant_id, requested_by) REFERENCES users(tenant_id, id);

ALTER TABLE webauthn_challenges
  DROP CONSTRAINT webauthn_challenges_purpose_check,
  ADD CONSTRAINT webauthn_challenges_purpose_check
    CHECK (purpose IN ('CREDENTIAL_REGISTRATION', 'MANDATE_APPROVAL', 'ACTION_APPROVAL'));

ALTER TABLE webauthn_challenges
  DROP CONSTRAINT webauthn_challenges_check1,
  ADD CONSTRAINT webauthn_challenges_check1 CHECK (
    (purpose = 'CREDENTIAL_REGISTRATION' AND resource_id IS NULL AND payload_hash IS NULL)
    OR (purpose = 'MANDATE_APPROVAL' AND resource_id IS NOT NULL AND payload_hash ~ '^[0-9a-f]{64}$')
    OR (purpose = 'ACTION_APPROVAL' AND resource_id IS NULL AND payload_hash ~ '^[0-9a-f]{64}$')
  );

CREATE TABLE integration_clients (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  client_id VARCHAR(150) NOT NULL,
  name VARCHAR(150) NOT NULL,
  status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED')),
  created_by UUID NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, created_by) REFERENCES users(tenant_id, id),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, client_id)
);
ALTER TABLE integration_clients ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_integration_clients ON integration_clients
  USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);

CREATE TABLE execution_consume_idempotency (
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  integration_client_id UUID NOT NULL,
  idempotency_key VARCHAR(150) NOT NULL,
  request_hash CHAR(64) NOT NULL,
  authorization_request_id UUID,
  consumed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, integration_client_id, idempotency_key),
  FOREIGN KEY (tenant_id, integration_client_id) REFERENCES integration_clients(tenant_id, id),
  FOREIGN KEY (tenant_id, authorization_request_id) REFERENCES authorization_requests(tenant_id, id)
);
ALTER TABLE execution_consume_idempotency ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_execution_consume_idempotency ON execution_consume_idempotency
  USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
