ALTER TABLE audit_events
  ADD COLUMN chain_seq BIGSERIAL NOT NULL;

CREATE UNIQUE INDEX uq_audit_events_tenant_seq
  ON audit_events(tenant_id, chain_seq DESC);
