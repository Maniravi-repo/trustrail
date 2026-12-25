-- TR-005: Revocation epochs and independent bank-feed reconciliation

ALTER TABLE tenants
  ADD COLUMN revocation_epoch BIGINT NOT NULL DEFAULT 1 CHECK (revocation_epoch > 0);

ALTER TABLE mandates
  ADD COLUMN revocation_epoch BIGINT NOT NULL DEFAULT 1 CHECK (revocation_epoch > 0);

CREATE TABLE reconciliation_feeds (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  rail VARCHAR(40) NOT NULL,
  currency CHAR(3) NOT NULL DEFAULT 'USD',
  last_cursor VARCHAR(150),
  last_opening_balance NUMERIC(19,4),
  last_closing_balance NUMERIC(19,4),
  feed_health VARCHAR(20) NOT NULL DEFAULT 'HEALTHY'
    CHECK (feed_health IN ('HEALTHY', 'DELAYED', 'DEGRADED', 'FAILED')),
  last_heartbeat_at TIMESTAMPTZ,
  last_fetched_at TIMESTAMPTZ,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, rail)
);

CREATE TABLE reconciliation_events (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  rail VARCHAR(40) NOT NULL,
  bank_tx_ref VARCHAR(150) NOT NULL,
  beneficiary_fingerprint VARCHAR(128),
  amount NUMERIC(19,4) NOT NULL CHECK (amount > 0),
  currency CHAR(3) NOT NULL,
  classification VARCHAR(20) NOT NULL CHECK (classification IN ('MATCHED', 'UNMATCHED', 'MISMATCHED')),
  matched_decision_id UUID,
  detail TEXT,
  occurred_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, bank_tx_ref),
  FOREIGN KEY (tenant_id, matched_decision_id) REFERENCES authorization_requests(tenant_id, id)
);

CREATE INDEX ix_reconciliation_events_tenant_class
  ON reconciliation_events(tenant_id, classification, created_at DESC);

ALTER TABLE reconciliation_feeds ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_reconciliation_feeds ON reconciliation_feeds
  USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);

ALTER TABLE reconciliation_events ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_reconciliation_events ON reconciliation_events
  USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
