# TrustRail v0.1 — System Architecture

## 1. Product boundary
TrustRail is a control plane that authorizes a specific proposed action before a downstream system executes it. It is not a payment processor, bank, ERP, or system of record for funds movement.

## 2. Modular monolith
Deploy one Spring Boot application with feature-oriented modules. Keep domain boundaries explicit; do not split into microservices in v0.1.

### Modules
- **Identity/Security:** OIDC user authentication, agent service authentication, tenant context, roles.
- **Agent Passport:** agent registration, accountable owner, environment, credential metadata, suspend/revoke lifecycle.
- **Supplier Registry:** supplier records and verified account fingerprints/evidence references.
- **IntentLock:** bounded mandates, approval, signing, expiry, revocation.
- **Policy:** versioned deterministic rules; decision reason codes.
- **Authorization:** canonical action normalization, transaction hashing, idempotency, decision orchestration.
- **VerifyMe:** independent human step-up approval bound to transaction hash.
- **Evidence:** signed decision/approval/execution receipts and append-only audit events.

## 3. Trust boundaries
The agent is an untrusted request originator. It cannot create or approve its own mandate, verify supplier bank details, change policy, or assert its own execution success. A finance administrator or trusted upstream process verifies supplier bank details. An authenticated downstream integration confirms execution.

## 4. Authorization flow
1. Authenticate caller and derive tenant from verified identity; never trust tenant header alone.
2. Authenticate agent service identity and verify active credential.
3. Load active mandate and verify agent, action type, validity window, and supplier scope.
4. Resolve supplier and exact bank-account reference; require active VERIFIED status.
5. Normalize transaction fields and calculate SHA-256 over canonical JSON.
6. Check replay/idempotency and evaluate mandatory constraints.
7. If a hard control fails, return DENY.
8. If hard controls pass but threshold/segregation policy requires a human, create REQUIRE_APPROVAL.
9. Otherwise issue short-lived, transaction-bound ALLOW authorization.
10. Trusted integration consumes authorization once, then reports execution result separately.

## 5. Decision semantics
- `DENY` is terminal for the request. Correct the underlying data and submit a new request.
- `REQUIRE_APPROVAL` is pending, not permission to execute. Approval must be performed by an eligible independent human and must match the same transaction hash.
- `ALLOW` is a short-lived permission for the exact canonical action. It is not proof of execution.

## 6. Transaction binding
Canonical action fields include tenant, agent, mandate, action type, supplier ID, bank-account ID/fingerprint reference, invoice reference, amount, currency, and business reference. Hash canonical UTF-8 JSON using SHA-256. Material changes require a new authorization request and invalidate prior approvals.

## 7. Key management
Use asymmetric signing keys. Private keys live in KMS/HSM in hosted environments, never in PostgreSQL or source control. Receipts include `kid`; retain public verification keys across rotations. Use distinct key purposes for mandate signing and decision receipts.

## 8. Persistence and tenancy
Every tenant-owned row has `tenant_id`. Enforce tenant checks in application services and PostgreSQL row-level security. Use composite unique constraints and tenant-scoped foreign keys where practical. Use `NUMERIC(19,4)` for money and `TIMESTAMPTZ` in UTC.

## 9. Failure behavior
Fail closed for financial authorization if identity, mandate, supplier verification, signature verification, policy evaluation, or replay checks are unavailable. Do not silently downgrade to allow. Distinguish operational 5xx from a valid DENY decision.

## 10. Deployment
Local: Docker Compose + PostgreSQL. First hosted environment: single application instance behind TLS reverse proxy, managed PostgreSQL, KMS, centralized logs/metrics, backups, and alerting. Add HA only after load and customer needs justify it.
