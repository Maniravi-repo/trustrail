-- Idempotent local sandbox demo scenario for TrustRail Console.
-- Run after infra/local/seed-local-oidc.sql:
--   Get-Content -Raw infra/local/seed-demo-scenario.sql | docker compose -f infra/local/compose.yaml exec -T postgres psql -U trustrail -d trustrail -v ON_ERROR_STOP=1

DO $$
DECLARE
  v_tenant_id UUID := '7e1e20b3-1ae6-4c7b-817e-d55ddb388801';
  v_admin_id UUID := '9f558318-7569-4942-bd59-ab7fa23a4f5b';
  v_approver_id UUID := '3fa385ad-23ac-4d7f-b13f-1a761c6ad805';
  v_agent_id UUID := '11111111-1111-4111-8111-000000000001';
  v_supplier_abc UUID := '22222222-2222-4222-8222-000000000001';
  v_supplier_other UUID := '22222222-2222-4222-8222-000000000002';
  v_acct_verified UUID := '33333333-3333-4333-8333-000000000001';
  v_acct_pending UUID := '33333333-3333-4333-8333-000000000002';
  v_acct_other UUID := '33333333-3333-4333-8333-000000000003';
  v_mandate_id UUID := '44444444-4444-4444-8444-000000000001';
  v_integration_id UUID := '55555555-5555-4555-8555-000000000001';
  v_policy_id UUID := '66666666-6666-4666-8666-000000000001';
BEGIN
  INSERT INTO agents (id, tenant_id, agent_key, name, owner_user_id, framework, environment, status)
  VALUES (v_agent_id, v_tenant_id, 'ap-agent-001', 'Accounts Payable Agent', v_admin_id, 'CUSTOM', 'DEV', 'ACTIVE')
  ON CONFLICT (tenant_id, agent_key) DO UPDATE SET
    name = EXCLUDED.name,
    status = 'ACTIVE',
    revoked_at = NULL;

  SELECT id INTO v_agent_id FROM agents WHERE tenant_id = v_tenant_id AND agent_key = 'ap-agent-001';

  INSERT INTO integration_clients (id, tenant_id, client_id, name, status, created_by)
  VALUES (v_integration_id, v_tenant_id, 'trustrail-local-integration', 'Local Mock AP Integration', 'ACTIVE', v_admin_id)
  ON CONFLICT (tenant_id, client_id) DO UPDATE SET
    name = EXCLUDED.name,
    status = 'ACTIVE';

  INSERT INTO suppliers (id, tenant_id, supplier_key, name, country_code, status)
  VALUES
    (v_supplier_abc, v_tenant_id, 'abc-supplies', 'ABC Supplies Inc.', 'US', 'ACTIVE'),
    (v_supplier_other, v_tenant_id, 'northwind-logistics', 'Northwind Logistics LLC', 'US', 'ACTIVE')
  ON CONFLICT (tenant_id, supplier_key) DO UPDATE SET
    name = EXCLUDED.name,
    status = 'ACTIVE';

  SELECT id INTO v_supplier_abc FROM suppliers WHERE tenant_id = v_tenant_id AND supplier_key = 'abc-supplies';
  SELECT id INTO v_supplier_other FROM suppliers WHERE tenant_id = v_tenant_id AND supplier_key = 'northwind-logistics';

  INSERT INTO supplier_bank_accounts (
    id, tenant_id, supplier_id, account_fingerprint, masked_account, bank_country, currency,
    verification_status, evidence_reference, verified_by, verified_at, status
  ) VALUES
    (
      v_acct_verified, v_tenant_id, v_supplier_abc,
      'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90',
      '****9042', 'US', 'USD', 'VERIFIED', 'demo-out-of-band-callback-9042', v_approver_id, now(), 'ACTIVE'
    ),
    (
      v_acct_pending, v_tenant_id, v_supplier_abc,
      'b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1',
      '****7711', 'US', 'USD', 'PENDING', 'unverified-email-request-7711', NULL, NULL, 'ACTIVE'
    ),
    (
      v_acct_other, v_tenant_id, v_supplier_other,
      'c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2',
      '****3300', 'US', 'USD', 'VERIFIED', 'demo-out-of-band-callback-3300', v_approver_id, now(), 'ACTIVE'
    )
  ON CONFLICT (tenant_id, supplier_id, account_fingerprint) DO NOTHING;

  INSERT INTO mandates (
    id, tenant_id, mandate_key, agent_id, principal_user_id, action_type, status,
    max_amount, max_per_transaction, currency, supplier_scope, constraints,
    valid_from, expires_at, signed_payload, signature, signing_key_id, created_by, approved_by
  ) VALUES (
    v_mandate_id, v_tenant_id, 'mandate_demo_ap_5000', v_agent_id, v_admin_id, 'INVOICE_PAYMENT', 'ACTIVE',
    5000.0000, 5000.0000, 'USD',
    jsonb_build_object('allowedSupplierIds', jsonb_build_array(v_supplier_abc::text)),
    jsonb_build_object('humanApprovalAbove', 3000.0000),
    now() - interval '1 day', now() + interval '90 days',
    jsonb_build_object('demo', true, 'note', 'Seeded sandbox mandate for local console demo'),
    '{"demo":true,"note":"seeded-local-sandbox-signature"}',
    'demo-local-seed-key',
    v_admin_id, v_approver_id
  )
  ON CONFLICT (tenant_id, mandate_key) DO UPDATE SET
    status = 'ACTIVE',
    expires_at = now() + interval '90 days',
    supplier_scope = EXCLUDED.supplier_scope,
    constraints = EXCLUDED.constraints;

  INSERT INTO policy_sets (id, tenant_id, name, version, status, rules, created_by)
  VALUES (
    v_policy_id, v_tenant_id, 'default-finance-policy', 1, 'ACTIVE',
    jsonb_build_object(
      'requireActiveAgent', true,
      'requireActiveMandate', true,
      'requireVerifiedSupplier', true,
      'requireVerifiedBankAccount', true,
      'requireExactBankAccountMatch', true,
      'denyExpiredMandate', true,
      'humanApprovalAbove', 3000.0000
    ),
    v_admin_id
  )
  ON CONFLICT (tenant_id, name, version) DO NOTHING;
END $$;
