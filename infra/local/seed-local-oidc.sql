INSERT INTO tenants (id, name, slug, status)
VALUES (
  '7e1e20b3-1ae6-4c7b-817e-d55ddb388801',
  'TrustRail Local Tenant',
  'trustrail-local',
  'ACTIVE'
)
ON CONFLICT (id) DO UPDATE SET
  name = EXCLUDED.name,
  slug = EXCLUDED.slug,
  status = EXCLUDED.status;

INSERT INTO users (
  id, tenant_id, external_subject, email, display_name, role, status
)
VALUES (
  '9f558318-7569-4942-bd59-ab7fa23a4f5b',
  '7e1e20b3-1ae6-4c7b-817e-d55ddb388801',
  '9f558318-7569-4942-bd59-ab7fa23a4f5b',
  'local-admin@example.invalid',
  'Local Admin',
  'ADMIN',
  'ACTIVE'
)
ON CONFLICT (tenant_id, external_subject) DO UPDATE SET
  email = EXCLUDED.email,
  display_name = EXCLUDED.display_name,
  role = EXCLUDED.role,
  status = EXCLUDED.status;

INSERT INTO users (
  id, tenant_id, external_subject, email, display_name, role, status
)
VALUES (
  '3fa385ad-23ac-4d7f-b13f-1a761c6ad805',
  '7e1e20b3-1ae6-4c7b-817e-d55ddb388801',
  '5f73c61f-f26f-4ef5-972f-ce0323db58d1',
  'finance-approver@example.invalid',
  'Finance Approver',
  'FINANCE',
  'ACTIVE'
)
ON CONFLICT (id) DO UPDATE SET
  external_subject = EXCLUDED.external_subject,
  email = EXCLUDED.email,
  display_name = EXCLUDED.display_name,
  role = EXCLUDED.role,
  status = EXCLUDED.status;
