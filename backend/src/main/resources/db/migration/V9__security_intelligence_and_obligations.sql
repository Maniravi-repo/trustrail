-- V9: Security intelligence, gateway registry, signed audit checkpoints,
-- business obligations, and agent assertion jti replay protection.

CREATE TABLE gateway_instances (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  gateway_id VARCHAR(150) NOT NULL,
  name VARCHAR(200) NOT NULL,
  endpoint_url VARCHAR(500),
  status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISABLED')),
  last_synced_epoch BIGINT NOT NULL DEFAULT 0,
  last_heartbeat_at TIMESTAMPTZ,
  created_by UUID NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, created_by) REFERENCES users(tenant_id, id),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, gateway_id)
);

CREATE TABLE security_incidents (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  severity VARCHAR(20) NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  category VARCHAR(60) NOT NULL,
  title VARCHAR(250) NOT NULL,
  detail TEXT,
  status VARCHAR(20) NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'INVESTIGATING', 'RESOLVED')),
  resource_type VARCHAR(80),
  resource_id UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  resolved_at TIMESTAMPTZ,
  resolved_by UUID,
  FOREIGN KEY (tenant_id, resolved_by) REFERENCES users(tenant_id, id),
  UNIQUE (tenant_id, id)
);

CREATE INDEX ix_security_incidents_tenant_status
  ON security_incidents(tenant_id, status, created_at DESC);

CREATE TABLE security_alerts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  incident_id UUID NOT NULL,
  channel VARCHAR(40) NOT NULL DEFAULT 'WEBHOOK' CHECK (channel IN ('WEBHOOK', 'EMAIL', 'SIEM', 'SLACK')),
  payload JSONB NOT NULL,
  status VARCHAR(20) NOT NULL DEFAULT 'QUEUED' CHECK (status IN ('QUEUED', 'SENT', 'FAILED')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, incident_id) REFERENCES security_incidents(tenant_id, id)
);

CREATE TABLE audit_checkpoints (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  chain_seq BIGINT NOT NULL,
  event_hash VARCHAR(128) NOT NULL,
  checkpoint_payload JSONB NOT NULL,
  signature TEXT NOT NULL,
  key_id VARCHAR(150) NOT NULL,
  created_by UUID NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, created_by) REFERENCES users(tenant_id, id),
  UNIQUE (tenant_id, chain_seq)
);

CREATE TABLE business_obligations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  supplier_id UUID NOT NULL,
  normalized_invoice_ref VARCHAR(150) NOT NULL,
  billing_period VARCHAR(40) NOT NULL DEFAULT 'ONE_TIME',
  milestone_key VARCHAR(60) NOT NULL DEFAULT 'FULL',
  original_amount NUMERIC(19,4) NOT NULL CHECK (original_amount > 0),
  currency CHAR(3) NOT NULL,
  status VARCHAR(20) NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'SETTLED', 'CANCELLED')),
  created_by UUID NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, supplier_id) REFERENCES suppliers(tenant_id, id),
  FOREIGN KEY (tenant_id, created_by) REFERENCES users(tenant_id, id),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, supplier_id, normalized_invoice_ref, billing_period, milestone_key)
);

CREATE TABLE agent_assertion_jtis (
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  agent_id UUID NOT NULL,
  jti VARCHAR(150) NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, agent_id, jti),
  FOREIGN KEY (tenant_id, agent_id) REFERENCES agents(tenant_id, id)
);

DO $$
DECLARE t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'gateway_instances',
    'security_incidents',
    'security_alerts',
    'audit_checkpoints',
    'business_obligations',
    'agent_assertion_jtis'
  ]
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation_%I ON %I USING (tenant_id = current_setting(''app.tenant_id'', true)::uuid) WITH CHECK (tenant_id = current_setting(''app.tenant_id'', true)::uuid)', t, t);
  END LOOP;
END $$;
