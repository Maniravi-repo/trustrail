# TrustRail Database Schema

The initial schema is `V1__initial_schema.sql`; mandate idempotency and WebAuthn state are added in `V2__mandate_workflow_and_webauthn.sql`; authorization-decision idempotency is added in `V3__authorization_idempotency.sql`; action approval, integration clients, and consumption idempotency are added in `V4__approval_and_integration_consumption.sql`; execution confirmation and retained receipt verification keys are added in `V5__execution_confirmation_and_receipt_keys.sql`; monotonic audit chain sequencing (`chain_seq BIGSERIAL` and `uq_audit_events_tenant_seq`) is added in `V6__audit_chain_sequence.sql`; high-assurance controls (supplier maker-checker, cooling-off, versioned bank accounts/mandates, normalized invoice refs, WebAuthn enrollment grants) are added in `V7__high_assurance_security_controls.sql`; revocation epochs and independent bank-feed reconciliation are added in `V8__epochs_and_reconciliation.sql`; security intelligence, gateway registry, signed audit checkpoints, business obligations, and agent assertion `jti` replay protection are added in `V9__security_intelligence_and_obligations.sql`.

## Conventions
- UUID primary keys.
- `tenant_id` on all tenant-owned tables.
- `NUMERIC(19,4)` for monetary values; never floating point.
- ISO-4217 currency codes and UTC `TIMESTAMPTZ`.
- JSONB only for bounded, versioned policy/action/evidence payloads; core relationships remain relational.
- Bank-account fingerprints use keyed HMAC (e.g. HMAC-SHA-256), not plain SHA-256. HMAC secret is outside the database.
- Never store full account numbers, card data, credentials, or private signing keys.

## Tables
| Table | Purpose |
|---|---|
| tenants | Customer organizations and status |
| users | OIDC-linked human identities and tenant roles |
| agents | Agent Passport records and lifecycle |
| agent_credentials | Public-key/certificate metadata only |
| suppliers | Tenant supplier master |
| supplier_bank_accounts | HMAC fingerprint, masked suffix, verification state |
| mandates | Signed delegated authority and constraints |
| policy_sets | Versioned deterministic policy configuration (at most one `ACTIVE` per tenant and name) |
| authorization_requests | Idempotent, transaction-bound decision requests (recording `policy_set_id`, `policy_version`, and lifecycle `status` including `AUTHORIZED`, `CONSUMED`, `EXECUTED`, `EXECUTION_FAILED`) |
| approval_requests | Independent human step-up workflow |
| authorization_tokens | One-time token hashes, expiry and consumption state |
| decision_receipts | Signed decision evidence |
| execution_receipts | Downstream integration execution result |
| audit_events | Append-only, hash-chained events with monotonic `chain_seq BIGSERIAL` |
| mandate_idempotency | Tenant-scoped mandate creation idempotency |
| authorization_idempotency | Tenant-scoped exact-decision idempotency and result link |
| integration_clients | Tenant-approved OIDC client identities for downstream execution |
| execution_consume_idempotency | Idempotent one-time token consumption by integration client |
| execution_confirm_idempotency | Idempotent downstream execution confirmation |
| decision_signing_keys | Retained public Ed25519 keys for receipt verification |
| webauthn_credentials | User passkey public keys and signature counters |
| webauthn_challenges | Expiring, single-use WebAuthn ceremony state |
| webauthn_enrollment_grants | Admin-issued single-use passkey enrollment grants (`issued_by <> user_id`, SHA-256 hex token hash only) |
| reconciliation_feeds | Per-tenant, per-rail bank-feed health (`HEALTHY`/`DEGRADED`/`FAILED`), cursor, and closing balance |
| reconciliation_events | Individual bank-feed reconciliation records (`MATCHED`/`UNMATCHED`/`MISMATCHED`) |
| gateway_instances | Registered customer enforcement gateway instances and status (`ACTIVE`/`DISABLED`) |
| security_incidents | Security incidents auto-created by reconciliation anomalies and emergency lockdown |
| security_alerts | Outbound alert records (`WEBHOOK`/`EMAIL`/`SIEM`/`SLACK`) linked to incidents |
| audit_checkpoints | Ed25519-signed checkpoints over `(tenant_id, chain_seq, event_hash)` for WORM export |
| business_obligations | Normalized supplier invoice obligations unique by billing period and milestone |
| agent_assertion_jtis | Single-use `jti` replay-protection ledger for `PRIVATE_KEY_JWT` agent assertions |

## Key invariants
1. Every query is tenant-scoped; RLS is defense in depth, not a substitute for service authorization.
2. Foreign keys must not allow cross-tenant relationships. Service layer validates tenant ownership; future hardening can use composite `(tenant_id,id)` keys throughout.
3. Mandate amount limits are positive and `max_per_transaction <= max_amount`.
4. Mandate approval requires an authorized human distinct from the creator where policy requires segregation.
5. Mandate approval requires a user-verified WebAuthn assertion over a single-use challenge bound to the exact mandate payload.
6. Supplier bank account is eligible only when `status=ACTIVE` and `verification_status=VERIFIED`.
7. Authorization idempotency key is unique per tenant. Same key + same request returns original result; same key + different request returns 409.
8. Approval references exact transaction hash.
9. Token consumption is atomic and one-time; Ed25519 JWTs are verified against retained public keys in `decision_signing_keys`.
10. Execution confirmation updates `authorization_requests.status` (`EXECUTED` on `SUCCEEDED`, `EXECUTION_FAILED` on `FAILED`, leaves `CONSUMED` on `UNKNOWN`). Mandate reservation totals count `CONSUMED`, `EXECUTED`, and unexpired unconsumed `AUTHORIZED` requests, automatically releasing expired tokens and confirmed `EXECUTION_FAILED` requests.
11. Audit events are append-only with monotonic per-tenant ordering via `chain_seq BIGSERIAL` and unique index `uq_audit_events_tenant_seq(tenant_id, chain_seq DESC)`; application role receives INSERT/SELECT, not UPDATE/DELETE.
12. Execution receipts are distinct from authorization receipts.

## Indexing
The migrations include tenant-scoped unique indexes and indexes for pending approvals, active mandates, active policy sets (`uq_policy_active_per_name`), supplier accounts, authorization lookup, unique execution receipts per authorization (`uq_execution_receipt_per_authorization`), and monotonic audit chain ordering (`uq_audit_events_tenant_seq`). Production should validate query plans with realistic tenant data.
