-- V10: Real two-session WebAuthn passkey approval workflow for resolving UNKNOWN executions (closes F-04).

CREATE TABLE execution_resolution_requests (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  authorization_request_id UUID NOT NULL,
  resolution VARCHAR(30) NOT NULL CHECK (resolution IN ('CONFIRMED_SUCCEEDED', 'CONFIRMED_FAILED')),
  bank_evidence_ref VARCHAR(250) NOT NULL,
  first_approver_id UUID NOT NULL,
  first_challenge_id UUID NOT NULL,
  second_approver_id UUID,
  second_challenge_id UUID,
  status VARCHAR(30) NOT NULL DEFAULT 'PENDING_SECOND_APPROVAL'
    CHECK (status IN ('PENDING_SECOND_APPROVAL', 'COMPLETED')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  completed_at TIMESTAMPTZ,
  FOREIGN KEY (tenant_id, authorization_request_id) REFERENCES authorization_requests(tenant_id, id),
  FOREIGN KEY (tenant_id, first_approver_id) REFERENCES users(tenant_id, id),
  FOREIGN KEY (tenant_id, second_approver_id) REFERENCES users(tenant_id, id),
  CHECK (second_approver_id IS NULL OR second_approver_id <> first_approver_id),
  UNIQUE (tenant_id, authorization_request_id)
);

ALTER TABLE execution_resolution_requests ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_execution_resolution_requests ON execution_resolution_requests
  USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
