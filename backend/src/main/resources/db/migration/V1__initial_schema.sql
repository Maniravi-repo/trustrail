CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE tenants (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name VARCHAR(200) NOT NULL,
  slug VARCHAR(100) NOT NULL UNIQUE,
  status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','SUSPENDED')),
  default_currency CHAR(3) NOT NULL DEFAULT 'USD',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  external_subject VARCHAR(255) NOT NULL,
  email VARCHAR(255) NOT NULL,
  display_name VARCHAR(200) NOT NULL,
  role VARCHAR(40) NOT NULL CHECK (role IN ('ADMIN','FINANCE','APPROVER','AUDITOR')),
  status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','SUSPENDED')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, external_subject),
  UNIQUE (tenant_id, email)
);

CREATE TABLE agents (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  agent_key VARCHAR(100) NOT NULL,
  name VARCHAR(200) NOT NULL,
  owner_user_id UUID NOT NULL,
  framework VARCHAR(80),
  environment VARCHAR(30) NOT NULL CHECK (environment IN ('DEV','STAGING','PROD')),
  status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','SUSPENDED','REVOKED')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  revoked_at TIMESTAMPTZ,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, agent_key),
  FOREIGN KEY (tenant_id, owner_user_id) REFERENCES users(tenant_id, id)
);

CREATE TABLE agent_credentials (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  agent_id UUID NOT NULL,
  credential_type VARCHAR(40) NOT NULL CHECK (credential_type IN ('PRIVATE_KEY_JWT','MTLS')),
  key_id VARCHAR(150) NOT NULL,
  public_key_reference TEXT NOT NULL,
  status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','ROTATED','REVOKED')),
  expires_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, agent_id) REFERENCES agents(tenant_id, id),
  UNIQUE (tenant_id, id)
);

CREATE TABLE suppliers (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  supplier_key VARCHAR(100) NOT NULL,
  name VARCHAR(200) NOT NULL,
  country_code CHAR(2) NOT NULL,
  status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','BLOCKED')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, supplier_key)
);

CREATE TABLE supplier_bank_accounts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  supplier_id UUID NOT NULL,
  account_fingerprint VARCHAR(128) NOT NULL,
  masked_account VARCHAR(40),
  bank_country CHAR(2) NOT NULL,
  currency CHAR(3) NOT NULL,
  verification_status VARCHAR(20) NOT NULL DEFAULT 'PENDING' CHECK (verification_status IN ('PENDING','VERIFIED','REJECTED')),
  evidence_reference TEXT,
  verified_by UUID,
  verified_at TIMESTAMPTZ,
  status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','REVOKED')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, supplier_id) REFERENCES suppliers(tenant_id, id),
  FOREIGN KEY (tenant_id, verified_by) REFERENCES users(tenant_id, id),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, supplier_id, account_fingerprint),
  CHECK ((verification_status = 'VERIFIED' AND verified_at IS NOT NULL AND verified_by IS NOT NULL) OR verification_status <> 'VERIFIED')
);

CREATE TABLE mandates (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  mandate_key VARCHAR(100) NOT NULL,
  agent_id UUID NOT NULL,
  principal_user_id UUID NOT NULL,
  action_type VARCHAR(80) NOT NULL CHECK (action_type IN ('INVOICE_PAYMENT')),
  status VARCHAR(20) NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT','PENDING_APPROVAL','ACTIVE','REVOKED','EXPIRED')),
  max_amount NUMERIC(19,4) NOT NULL CHECK (max_amount > 0),
  max_per_transaction NUMERIC(19,4) NOT NULL CHECK (max_per_transaction > 0 AND max_per_transaction <= max_amount),
  currency CHAR(3) NOT NULL,
  supplier_scope JSONB NOT NULL,
  constraints JSONB NOT NULL DEFAULT '{}'::jsonb,
  valid_from TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  signed_payload JSONB,
  signature TEXT,
  signing_key_id VARCHAR(150),
  created_by UUID NOT NULL,
  approved_by UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, agent_id) REFERENCES agents(tenant_id, id),
  FOREIGN KEY (tenant_id, principal_user_id) REFERENCES users(tenant_id, id),
  FOREIGN KEY (tenant_id, created_by) REFERENCES users(tenant_id, id),
  FOREIGN KEY (tenant_id, approved_by) REFERENCES users(tenant_id, id),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, mandate_key),
  CHECK (expires_at > valid_from),
  CHECK (status <> 'ACTIVE' OR (signature IS NOT NULL AND signing_key_id IS NOT NULL AND approved_by IS NOT NULL))
);

CREATE TABLE policy_sets (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  name VARCHAR(150) NOT NULL,
  version INTEGER NOT NULL CHECK (version > 0),
  status VARCHAR(20) NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT','ACTIVE','ARCHIVED')),
  rules JSONB NOT NULL,
  created_by UUID NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, created_by) REFERENCES users(tenant_id, id),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, name, version)
);
CREATE UNIQUE INDEX uq_policy_active_per_name ON policy_sets(tenant_id, name) WHERE status = 'ACTIVE';

CREATE TABLE authorization_requests (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  request_key VARCHAR(100) NOT NULL,
  idempotency_key VARCHAR(150) NOT NULL,
  request_hash VARCHAR(128) NOT NULL,
  agent_id UUID NOT NULL,
  mandate_id UUID NOT NULL,
  supplier_id UUID NOT NULL,
  supplier_bank_account_id UUID NOT NULL,
  invoice_reference VARCHAR(150) NOT NULL,
  amount NUMERIC(19,4) NOT NULL CHECK (amount > 0),
  currency CHAR(3) NOT NULL,
  transaction_hash VARCHAR(128) NOT NULL,
  action_payload JSONB NOT NULL,
  decision VARCHAR(30) NOT NULL CHECK (decision IN ('ALLOW','DENY','REQUIRE_APPROVAL')),
  reason_codes JSONB NOT NULL DEFAULT '[]'::jsonb,
  status VARCHAR(30) NOT NULL,
  policy_set_id UUID,
  policy_version INTEGER,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, agent_id) REFERENCES agents(tenant_id, id),
  FOREIGN KEY (tenant_id, mandate_id) REFERENCES mandates(tenant_id, id),
  FOREIGN KEY (tenant_id, supplier_id) REFERENCES suppliers(tenant_id, id),
  FOREIGN KEY (tenant_id, supplier_bank_account_id) REFERENCES supplier_bank_accounts(tenant_id, id),
  FOREIGN KEY (tenant_id, policy_set_id) REFERENCES policy_sets(tenant_id, id),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, request_key),
  UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX ix_auth_agent_created ON authorization_requests(tenant_id, agent_id, created_at DESC);
CREATE INDEX ix_auth_supplier_created ON authorization_requests(tenant_id, supplier_id, created_at DESC);

CREATE TABLE approval_requests (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  authorization_request_id UUID NOT NULL,
  requested_approver_role VARCHAR(40) NOT NULL CHECK (requested_approver_role IN ('ADMIN','FINANCE','APPROVER')),
  assigned_approver_id UUID,
  status VARCHAR(20) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING','APPROVED','REJECTED','EXPIRED','CANCELLED')),
  challenge_reference VARCHAR(150) NOT NULL,
  transaction_hash VARCHAR(128) NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  decided_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, authorization_request_id) REFERENCES authorization_requests(tenant_id, id),
  FOREIGN KEY (tenant_id, assigned_approver_id) REFERENCES users(tenant_id, id),
  UNIQUE (tenant_id, id)
);
CREATE INDEX ix_approval_pending ON approval_requests(tenant_id, status, expires_at) WHERE status = 'PENDING';

CREATE TABLE authorization_tokens (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  authorization_request_id UUID NOT NULL,
  token_id_hash VARCHAR(128) NOT NULL,
  transaction_hash VARCHAR(128) NOT NULL,
  audience VARCHAR(150) NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  consumed_by VARCHAR(150),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, authorization_request_id) REFERENCES authorization_requests(tenant_id, id),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, token_id_hash)
);

CREATE TABLE decision_receipts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  authorization_request_id UUID NOT NULL,
  decision VARCHAR(30) NOT NULL CHECK (decision IN ('ALLOW','DENY','REQUIRE_APPROVAL')),
  transaction_hash VARCHAR(128) NOT NULL,
  mandate_hash VARCHAR(128) NOT NULL,
  policy_version INTEGER NOT NULL,
  receipt_payload JSONB NOT NULL,
  signature TEXT NOT NULL,
  key_id VARCHAR(150) NOT NULL,
  issued_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  FOREIGN KEY (tenant_id, authorization_request_id) REFERENCES authorization_requests(tenant_id, id),
  UNIQUE (tenant_id, id)
);

CREATE TABLE execution_receipts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  authorization_request_id UUID NOT NULL,
  decision_receipt_id UUID NOT NULL,
  execution_reference VARCHAR(150) NOT NULL,
  execution_status VARCHAR(30) NOT NULL CHECK (execution_status IN ('SUCCEEDED','FAILED','UNKNOWN')),
  execution_evidence JSONB NOT NULL DEFAULT '{}'::jsonb,
  received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, authorization_request_id) REFERENCES authorization_requests(tenant_id, id),
  FOREIGN KEY (tenant_id, decision_receipt_id) REFERENCES decision_receipts(tenant_id, id),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, execution_reference)
);

CREATE TABLE audit_events (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  actor_type VARCHAR(30) NOT NULL CHECK (actor_type IN ('USER','AGENT','SYSTEM','INTEGRATION')),
  actor_id UUID,
  event_type VARCHAR(100) NOT NULL,
  resource_type VARCHAR(80) NOT NULL,
  resource_id UUID NOT NULL,
  event_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
  previous_event_hash VARCHAR(128),
  event_hash VARCHAR(128) NOT NULL,
  occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id)
);
CREATE INDEX ix_audit_tenant_time ON audit_events(tenant_id, occurred_at DESC);

-- RLS is enabled here; application connection must set a transaction-local tenant context.
-- Example: SET LOCAL app.tenant_id = '<uuid>';
DO $$
DECLARE t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY['users','agents','agent_credentials','suppliers','supplier_bank_accounts','mandates','policy_sets','authorization_requests','approval_requests','authorization_tokens','decision_receipts','execution_receipts','audit_events']
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation_%I ON %I USING (tenant_id = current_setting(''app.tenant_id'', true)::uuid) WITH CHECK (tenant_id = current_setting(''app.tenant_id'', true)::uuid)', t, t);
  END LOOP;
END $$;

-- In production, grant the application role INSERT/SELECT only on audit_events.
-- Do not run application traffic as table owner or superuser; those roles can bypass RLS.
