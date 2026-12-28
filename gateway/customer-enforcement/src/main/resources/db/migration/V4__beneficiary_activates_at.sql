-- V4: Persist signed cooling-off activates_at_epoch_seconds on gateway_beneficiary_state
-- so gateways enforce cooling-off independently even after restarts.

ALTER TABLE gateway_beneficiary_state
  ADD COLUMN IF NOT EXISTS activates_at_epoch_seconds BIGINT NOT NULL DEFAULT 0
  CHECK (activates_at_epoch_seconds >= 0);
