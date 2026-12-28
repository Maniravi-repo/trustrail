-- V2: Transactional confirmation outbox + hierarchical spending ceiling scopes (GLOBAL / ENTITY / TENANT).

ALTER TABLE gateway_ledger_entries
  ADD COLUMN IF NOT EXISTS entity_id VARCHAR(150) NOT NULL DEFAULT 'default';

CREATE INDEX IF NOT EXISTS ix_gateway_ledger_entity_currency_time
  ON gateway_ledger_entries(entity_id, currency, consumed_at DESC);

CREATE INDEX IF NOT EXISTS ix_gateway_ledger_currency_time
  ON gateway_ledger_entries(currency, consumed_at DESC);

CREATE TABLE gateway_scope_locks (
  scope_type VARCHAR(20) NOT NULL CHECK (scope_type IN ('GLOBAL', 'ENTITY', 'TENANT')),
  scope_id VARCHAR(150) NOT NULL,
  currency CHAR(3) NOT NULL,
  PRIMARY KEY (scope_type, scope_id, currency)
);

CREATE TABLE gateway_confirm_outbox (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  jti VARCHAR(150) NOT NULL UNIQUE REFERENCES gateway_ledger_entries(jti),
  decision_id VARCHAR(150) NOT NULL,
  execution_reference VARCHAR(150) NOT NULL,
  execution_status VARCHAR(20) NOT NULL CHECK (execution_status IN ('SUCCEEDED', 'FAILED', 'UNKNOWN')),
  idempotency_key VARCHAR(150) NOT NULL UNIQUE,
  status VARCHAR(20) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'SENT', 'DEAD_LETTER')),
  attempts INT NOT NULL DEFAULT 0,
  max_attempts INT NOT NULL DEFAULT 8,
  next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_error TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  sent_at TIMESTAMPTZ
);

CREATE INDEX ix_gateway_outbox_pending
  ON gateway_confirm_outbox(status, next_attempt_at ASC)
  WHERE status = 'PENDING';
