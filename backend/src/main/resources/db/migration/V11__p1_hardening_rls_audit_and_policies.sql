-- V11: Sprint 3 P1 hardening
--   F-05: FORCE ROW LEVEL SECURITY on all tenant-scoped tables so table owners cannot bypass RLS.
--   F-17: Preserve canonical pre-hash JSON text on audit_events for byte-exact chain verification.

ALTER TABLE audit_events
  ADD COLUMN IF NOT EXISTS canonical_payload TEXT;

DO $$
DECLARE
  t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'users','agents','agent_credentials','suppliers','supplier_bank_accounts',
    'mandates','policy_sets','authorization_requests','approval_requests',
    'authorization_tokens','decision_receipts','execution_receipts','audit_events',
    'mandate_idempotency','authorization_idempotency','integration_clients',
    'execution_consume_idempotency','execution_confirm_idempotency',
    'webauthn_credentials','webauthn_challenges','webauthn_enrollment_grants',
    'reconciliation_feeds','reconciliation_events','gateway_instances',
    'security_incidents','security_alerts','audit_checkpoints',
    'business_obligations','agent_assertion_jtis','execution_resolution_requests'
  ]
  LOOP
    IF EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = 'public' AND tablename = t) THEN
      EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    END IF;
  END LOOP;
END $$;
