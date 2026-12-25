CREATE TABLE decision_signing_keys (
  key_id VARCHAR(150) PRIMARY KEY,
  algorithm VARCHAR(20) NOT NULL CHECK (algorithm = 'Ed25519'),
  public_key_x509_base64 TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  retired_at TIMESTAMPTZ
);

CREATE TABLE execution_confirm_idempotency (
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  integration_client_id UUID NOT NULL,
  idempotency_key VARCHAR(150) NOT NULL,
  request_hash CHAR(64) NOT NULL,
  execution_receipt_id UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, integration_client_id, idempotency_key),
  FOREIGN KEY (tenant_id, integration_client_id) REFERENCES integration_clients(tenant_id, id),
  FOREIGN KEY (tenant_id, execution_receipt_id) REFERENCES execution_receipts(tenant_id, id)
);
CREATE UNIQUE INDEX uq_execution_receipt_per_authorization
  ON execution_receipts(tenant_id, authorization_request_id);
ALTER TABLE execution_confirm_idempotency ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_execution_confirm_idempotency ON execution_confirm_idempotency
  USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
