-- Customer-side Enforcement Gateway HA Ledger (PostgreSQL)

CREATE TABLE gateway_ceiling_locks (
  tenant_id VARCHAR(150) NOT NULL,
  currency CHAR(3) NOT NULL,
  PRIMARY KEY (tenant_id, currency)
);

CREATE TABLE gateway_ledger_entries (
  jti VARCHAR(150) PRIMARY KEY,
  tenant_id VARCHAR(150) NOT NULL,
  mandate_id VARCHAR(150) NOT NULL,
  transaction_hash VARCHAR(128) NOT NULL,
  amount NUMERIC(19,4) NOT NULL CHECK (amount > 0),
  currency CHAR(3) NOT NULL,
  execution_reference VARCHAR(150) NOT NULL,
  status VARCHAR(20) NOT NULL CHECK (status IN ('CONSUMED', 'EXECUTING', 'SUCCEEDED', 'FAILED', 'UNKNOWN')),
  local_co_signature TEXT NOT NULL,
  local_key_id VARCHAR(150) NOT NULL,
  consumed_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX ix_gateway_ledger_tenant_currency_time
  ON gateway_ledger_entries(tenant_id, currency, consumed_at DESC);

CREATE TABLE gateway_epoch_floors (
  scope_type VARCHAR(20) NOT NULL CHECK (scope_type IN ('TENANT', 'MANDATE')),
  scope_id VARCHAR(150) NOT NULL,
  epoch_floor BIGINT NOT NULL CHECK (epoch_floor > 0),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (scope_type, scope_id)
);
