CREATE TABLE authorization_idempotency (
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  idempotency_key VARCHAR(150) NOT NULL,
  request_hash VARCHAR(128) NOT NULL,
  authorization_request_id UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, idempotency_key),
  FOREIGN KEY (tenant_id, authorization_request_id) REFERENCES authorization_requests(tenant_id, id)
);

ALTER TABLE authorization_idempotency ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_authorization_idempotency ON authorization_idempotency
  USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);

CREATE INDEX ix_authorization_idempotency_request
  ON authorization_idempotency(tenant_id, authorization_request_id)
  WHERE authorization_request_id IS NOT NULL;
