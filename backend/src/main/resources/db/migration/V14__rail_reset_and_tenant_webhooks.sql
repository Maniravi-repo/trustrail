-- V14: Dual-controlled reset requests for FAILED reconciliation rails (F-22)
-- and per-tenant HTTPS-only alert webhook configuration (F-23).

CREATE TABLE reconciliation_feed_reset_requests (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  rail VARCHAR(40) NOT NULL,
  reason VARCHAR(500) NOT NULL,
  evidence_ref VARCHAR(250) NOT NULL,
  requested_by UUID NOT NULL,
  approved_by UUID,
  decision_note VARCHAR(500),
  status VARCHAR(30) NOT NULL DEFAULT 'PENDING_APPROVAL'
    CHECK (status IN ('PENDING_APPROVAL', 'APPROVED', 'REJECTED')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  decided_at TIMESTAMPTZ,
  FOREIGN KEY (tenant_id, requested_by) REFERENCES users(tenant_id, id),
  FOREIGN KEY (tenant_id, approved_by) REFERENCES users(tenant_id, id),
  CHECK (approved_by IS NULL OR approved_by <> requested_by)
);

CREATE UNIQUE INDEX uq_recon_reset_pending_per_rail
  ON reconciliation_feed_reset_requests (tenant_id, rail)
  WHERE status = 'PENDING_APPROVAL';

ALTER TABLE reconciliation_feed_reset_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE reconciliation_feed_reset_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_recon_reset_requests ON reconciliation_feed_reset_requests
  USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);

CREATE TABLE tenant_alert_webhooks (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL UNIQUE REFERENCES tenants(id),
  webhook_url TEXT NOT NULL CHECK (webhook_url LIKE 'https://%'),
  hmac_secret TEXT,
  enabled BOOLEAN NOT NULL DEFAULT true,
  updated_by UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, updated_by) REFERENCES users(tenant_id, id)
);

ALTER TABLE tenant_alert_webhooks ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_alert_webhooks FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_tenant_alert_webhooks ON tenant_alert_webhooks
  USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
