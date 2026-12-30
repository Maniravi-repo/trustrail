-- V13: Execution resolution reject/expire lifecycle (N-05) and support for dual-controlled
-- release of bank-declined FAILED executions (N-03, F-15).

ALTER TABLE execution_resolution_requests
  DROP CONSTRAINT IF EXISTS execution_resolution_requests_status_check;

ALTER TABLE execution_resolution_requests
  ADD CONSTRAINT execution_resolution_requests_status_check
  CHECK (status IN ('PENDING_SECOND_APPROVAL', 'COMPLETED', 'REJECTED', 'EXPIRED'));

ALTER TABLE execution_resolution_requests
  ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ NOT NULL DEFAULT (now() + interval '24 hours'),
  ADD COLUMN IF NOT EXISTS rejected_by UUID,
  ADD COLUMN IF NOT EXISTS rejection_reason VARCHAR(500),
  ADD COLUMN IF NOT EXISTS rejected_at TIMESTAMPTZ;

ALTER TABLE execution_resolution_requests
  DROP CONSTRAINT IF EXISTS execution_resolution_requests_tenant_id_authorization_reque_key;

CREATE UNIQUE INDEX IF NOT EXISTS uq_exec_resolution_active
  ON execution_resolution_requests (tenant_id, authorization_request_id)
  WHERE status IN ('PENDING_SECOND_APPROVAL', 'COMPLETED');

ALTER TABLE execution_resolution_requests
  ADD CONSTRAINT fk_exec_resolution_rejected_by
  FOREIGN KEY (tenant_id, rejected_by) REFERENCES users(tenant_id, id);

ALTER TABLE execution_resolution_requests FORCE ROW LEVEL SECURITY;
