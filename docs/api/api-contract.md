# API Contract Notes

Base path: `/api/v1`. OpenAPI contract: `openapi.yaml`.

## Common headers
- `Authorization: Bearer <token>`
- `X-Tenant-ID: <uuid>` (must match the validated JWT `tenant_id` claim; never accepted as authority by itself)
- `X-Correlation-ID: <uuid>`
- `Idempotency-Key: <opaque unique value>` for state-changing requests
- `X-Agent-Assertion: <compact Ed25519 JWT>` (optional on `POST /authorization/decisions`; `PRIVATE_KEY_JWT` assertion signed by an active `agent_credentials` public key for the requesting `agentId`)

## Agent Passport identity requirements
- Validate bearer tokens against the configured OIDC issuer and the `trustrail-api` audience.
- The JWT `sub` must match an active row in `users.external_subject`, scoped to the active tenant in `tenant_id`.
- `ADMIN` and `FINANCE` users may register, suspend, and revoke agents, as well as register and rotate agent signing credentials (`PRIVATE_KEY_JWT` Ed25519 X.509 public keys; private keys are never stored). Any active tenant role may list agents and credential metadata.
- `ADMIN` and `FINANCE` users may register suppliers, add account fingerprints, and verify supplier bank accounts. Any active tenant role may list suppliers and their bank accounts.
- `ADMIN` and `FINANCE` users may create draft versioned policy sets and activate a policy version (archiving any previous active version of the same name). `ADMIN`, `FINANCE`, and `AUDITOR` users may list policy sets.
- `GET /receipts/keys/{keyId}` is accessible to `ADMIN`, `FINANCE`, and `AUDITOR` human users as well as authenticated integration clients.
- Static local helper HTML pages (`/local-*.html`) are disabled unless `TRUSTRAIL_LOCAL_HELPERS_ENABLED=true`.
- Bank account registration accepts a keyed HMAC fingerprint from a trusted onboarding service; callers never send full account numbers, and the fingerprint is not returned by the API.
- Bank account verification records an authorized user's out-of-band decision and timestamp; it does not claim an independent bank ownership check.
- `ADMIN` and `FINANCE` users may create and submit mandates. An approver must be a different active tenant user, have one of those roles, and complete a user-verified WebAuthn assertion bound to the exact mandate payload.
- Users register WebAuthn credentials through the authenticated registration challenge flow. Challenges expire after five minutes and are single-use.
- The database transaction sets `app.tenant_id` before touching RLS-protected tenant tables.
- If `OIDC_ISSUER_URI` is unset, only `/actuator/health` is accessible; API routes fail closed.

## Endpoint inventory
| Method | Path | Purpose |
|---|---|---|
| POST | `/agents` | Register agent |
| GET | `/agents` | List agents |
| POST | `/agents/{agentId}/suspend` | Suspend agent |
| POST | `/agents/{agentId}/revoke` | Revoke agent |
| POST | `/agents/{agentId}/credentials` | Register Ed25519 `PRIVATE_KEY_JWT` public key (`ADMIN`/`FINANCE`) |
| GET | `/agents/{agentId}/credentials` | List agent credential metadata |
| POST | `/agents/{agentId}/credentials/rotate` | Rotate active agent key to a new public key (`ADMIN`/`FINANCE`) |
| GET | `/suppliers` | List suppliers |
| POST | `/suppliers` | Register supplier |
| GET | `/suppliers/{supplierId}/bank-accounts` | List supplier bank accounts (fingerprints omitted) |
| POST | `/suppliers/{id}/bank-accounts` | Add account fingerprint |
| POST | `/bank-accounts/{id}/verify` | Finance-admin verification (enqueues signed `ACTIVE` sync with cooling-off; `paymentReady=false` until synced & cooled off) |
| POST | `/bank-accounts/{id}/change` | Rotate/change supplier bank account (resets to `PENDING`, increments `accountVersion`, enqueues signed `PENDING` sync; `ADMIN`/`FINANCE`) |
| POST | `/bank-accounts/{id}/revoke` | Permanently revoke supplier bank account (increments `accountVersion`, enqueues signed `REVOKED` sync; `ADMIN`/`FINANCE`) |
| GET | `/bank-accounts/{id}/sync-status` | View payment readiness, `beneficiary_sync_outbox` records, and dead-letter count (`ADMIN`/`FINANCE`/`AUDITOR`) |
| POST | `/beneficiary-sync/outbox/dispatch` | Manually dispatch due `PENDING` beneficiary-sync outbox records (`ADMIN`/`FINANCE`) |
| POST | `/beneficiary-sync/outbox/{outboxId}/requeue` | Requeue a `DEAD_LETTER` beneficiary-sync outbox record (`ADMIN`) |
| GET | `/mandates` | List mandates |
| POST | `/mandates` | Create draft mandate |
| GET | `/mandates/{id}` | Read mandate terms/status |
| POST | `/mandates/{id}/submit` | Submit mandate |
| POST | `/mandates/{id}/approval-challenges` | Start WebAuthn step-up |
| POST | `/mandates/{id}/approve` | Approve/sign mandate |
| POST | `/mandates/{id}/revoke` | Revoke mandate |
| POST | `/policies` | Create draft versioned policy set (`ADMIN`/`FINANCE`) |
| GET | `/policies` | List policy sets (`ADMIN`/`FINANCE`/`AUDITOR`) |
| POST | `/policies/{policyId}/activate` | Activate policy set version (`ADMIN`/`FINANCE`) |
| POST | `/auth/webauthn/enrollment-grants` | Issue single-use 15-minute passkey enrollment grant (`ADMIN`; cannot self-grant) |
| POST | `/auth/webauthn/registration-challenges` | Start passkey registration |
| POST | `/auth/webauthn/credentials` | Finish passkey registration (requires `enrollmentGrantToken` when grant policy is enabled or user already has a passkey) |
| GET | `/integrations` | List registered integration clients |
| POST | `/integrations` | Register a tenant-scoped OIDC client for authorization consumption |
| POST | `/authorization/decisions` | Evaluate proposed action (optional `X-Agent-Assertion`) |
| GET | `/approvals/pending` | List pending approvals (`?limit=`, default 50, max 100; `ADMIN`/`FINANCE`) |
| GET | `/approvals/{id}` | Get approval summary (`ADMIN`/`FINANCE`) |
| POST | `/approvals/{id}/challenges` | Start passkey step-up for exact action approval or rejection |
| POST | `/approvals/{id}/approve` | Approve exact action |
| POST | `/approvals/{id}/reject` | Reject exact action |
| POST | `/executions/consume` | Consume one-time authorization |
| POST | `/executions/confirm` | Report downstream execution |
| POST | `/executions/{decisionId}/resolve` | Dual-control manual resolution of `UNKNOWN` execution (`ADMIN`/`FINANCE`; distinct `secondApproverId`, blocks requester) |
| POST | `/reconciliation/bank-feed` | Ingest bank statement batch for independent reconciliation & fail-closed rail freeze (`ADMIN`/`FINANCE`) |
| GET | `/reconciliation/status` | Query reconciliation feed health and recent events (`?limit=`, default 50, max 200; `ADMIN`/`FINANCE`/`AUDITOR`) |
| POST | `/security/freeze` | Emergency lockdown / kill switch for `TENANT`, `AGENT`, `MANDATE`, `SUPPLIER`, or `INTEGRATION` (`ADMIN`) |
| GET | `/security/incidents` | List security incidents (`?limit=`, default 50, max 200; `ADMIN`/`FINANCE`/`AUDITOR`) |
| GET | `/security/alerts` | List queued/sent security alerts (`?limit=`, default 50, max 200; `ADMIN`/`FINANCE`/`AUDITOR`) |
| POST | `/security/alerts/dispatch` | Dispatch queued `WEBHOOK` alerts for the tenant (disabled unless `TRUSTRAIL_ALERT_WEBHOOK_URL` is set; optional HMAC via `TRUSTRAIL_ALERT_WEBHOOK_SECRET`; `ADMIN`) |
| POST | `/security/incidents/{incidentId}/resolve` | Resolve an open security incident (`ADMIN`) |
| GET | `/gateways` | List registered customer enforcement gateway instances (`ADMIN`/`FINANCE`/`AUDITOR`) |
| POST | `/gateways` | Register a customer enforcement gateway instance (`ADMIN`) |
| POST | `/gateways/{gatewayRowId}/disable` | Disable a registered gateway instance (`ADMIN`) |
| GET | `/obligations` | List business obligations (`ADMIN`/`FINANCE`/`AUDITOR`) |
| POST | `/obligations` | Register a normalized invoice obligation keyed by billing period and milestone (`ADMIN`/`FINANCE`) |
| GET | `/receipts/{id}` | Retrieve signed receipt |
| POST | `/receipts/verify` | Verify receipt signature |
| GET | `/receipts/keys/{keyId}` | Retrieve Ed25519 public verification key (`ADMIN`/`FINANCE`/`AUDITOR` or integration client) |
| GET | `/audit/events` | Query audit events (`?resourceType=&resourceId=&eventType=&limit=`, default 50, max 200; `ADMIN`/`FINANCE`/`AUDITOR`) |
| POST | `/audit/checkpoints` | Create an Ed25519-signed audit chain checkpoint for WORM export (`ADMIN`/`FINANCE`/`AUDITOR`) |
| GET | `/audit/checkpoints` | List signed audit chain checkpoints (`?limit=`, default 20, max 100; `ADMIN`/`FINANCE`/`AUDITOR`) |

## Decision semantics
A valid business decision is returned with HTTP 200 and `decision=ALLOW|DENY|REQUIRE_APPROVAL`. Transport/authentication/validation failures use HTTP errors. `REQUIRE_APPROVAL` is not permission to execute.

`POST /authorization/decisions` is available to the authenticated mandate principal or to a caller presenting a valid `X-Agent-Assertion` (`PRIVATE_KEY_JWT` Ed25519 compact JWT with `alg=EdDSA`, active `kid` in `agent_credentials`, `iss`/`sub` equal to `agentId`, `aud` equal to the configured API audience, and bounded `iat`/`exp` up to 300s). It hashes the canonical tenant, agent, mandate, registered integration, action, and bounded context; same idempotency key plus same payload returns the stored decision. Decisions are evaluated through the deterministic `PolicyEvaluator` interface (`DefaultPolicyEvaluator`), reading the tenant's active `policy_sets` row and recording `policy_set_id` and `policy_version` on both `authorization_requests` and `decision_receipts`. Policy `humanApprovalAbove` thresholds may tighten (lower) a mandate's threshold, never loosen it; policy `maxPerTransaction` caps per-transaction amounts. Every decision receives a signed five-minute receipt. `ALLOW` also receives a short-lived Ed25519 JWT bound to the exact transaction and registered integration audience. `REQUIRE_APPROVAL` creates a pending approval record. Approve and reject require a different active `ADMIN` or `FINANCE` user to complete user-verified WebAuthn step-up on the exact transaction.

Integration clients are registered by tenant `ADMIN` or `FINANCE` users. The token-consumption endpoint requires a validated OIDC service token whose `azp` matches the registered client ID and whose trusted `integration_id` claim matches `azp`. Configure the identity provider to issue that claim only to service clients. The integration must send the same ID, transaction hash, and token audience. `POST /executions/consume` verifies the Ed25519 authorization JWT cryptographically against retained public keys in `decision_signing_keys`. Consumption is atomic and idempotent per integration client and idempotency key.

Execution confirmation (`POST /executions/confirm`) updates `authorization_requests.status` to `EXECUTED` on `SUCCEEDED`, `EXECUTION_FAILED` on `FAILED`, and leaves it `CONSUMED` on `UNKNOWN`. Mandate reservation accounting counts `CONSUMED`, `EXECUTED`, and unexpired unconsumed `AUTHORIZED` requests, automatically releasing expired-but-unconsumed `AUTHORIZED` tokens and confirmed `EXECUTION_FAILED` requests.

## V7/V8 & Track B security endpoints
- `POST /auth/webauthn/enrollment-grants` (`ADMIN`): accepts `{userId}` (must be a different active user in the tenant) and returns `201 {grantId, userId, enrollmentToken, expiresAt}` (900s TTL, single-use; only SHA-256 hex hash is stored in `webauthn_enrollment_grants`). `POST /auth/webauthn/credentials` accepts optional `enrollmentGrantToken` (required when `trustrail.webauthn.require-enrollment-grant=true` or when the user already has a passkey).
- `POST /reconciliation/bank-feed` (`ADMIN`/`FINANCE`): ingests a bank statement batch (`rail`, `currency`, `cursor`, optional `expectedPreviousCursor`, `openingBalance`, `closingBalance`, `entries[]`). Detects balance mismatches, cursor gaps, unmatched debits, and beneficiary/amount/currency mismatches; marks the rail `FAILED` (never auto-resetting to `HEALTHY`) and blocks subsequent authorizations on that rail.
- `GET /reconciliation/status` (`ADMIN`/`FINANCE`/`AUDITOR`): returns `{feeds, events}` (`?limit=`, default 50, max 200).
- `POST /security/freeze` (`ADMIN`): accepts `{targetType: TENANT|AGENT|MANDATE|SUPPLIER|INTEGRATION, targetId?, integrationClientId?, reason}`. Revokes/blocks/suspends the target (for `TENANT`, revokes all active mandates and marks all feeds `FAILED`), increments `tenants.revocation_epoch` (and `mandates.revocation_epoch` when revoking mandates), and emits an `EMERGENCY_LOCKDOWN` audit event.
- `POST /executions/{decisionId}/resolve` (`ADMIN`/`FINANCE`): dual-control manual resolution for `CONSUMED` + `UNKNOWN` executions (`{resolution: CONFIRMED_SUCCEEDED|CONFIRMED_FAILED, bankEvidenceRef, secondApproverId}`). Caller must differ from `secondApproverId` (an active `ADMIN`/`FINANCE`/`APPROVER`), and neither may be the original `requested_by`.
- `PaymentAction` supports optional `rail` (default `BANK_TRANSFER`), `valueDate`, and `feeBearer` (default `SHA`), all bound into the domain-separated `TRUSTRAIL:PAYMENT:V1:` transaction hash.

## V9 security intelligence, gateway registry, checkpoints, and obligations
- `GET /security/incidents` & `GET /security/alerts` (`ADMIN`/`FINANCE`/`AUDITOR`): list auto-created `CRITICAL` incidents and queued `WEBHOOK` alerts generated by `UNMATCHED`/`MISMATCHED` reconciliation debits and `EMERGENCY_LOCKDOWN`.
- `POST /security/incidents/{incidentId}/resolve` (`ADMIN`): resolves an open incident with optional `{note}` and emits `SECURITY_INCIDENT_RESOLVED`.
- `GET /gateways`, `POST /gateways` (`ADMIN`), `POST /gateways/{gatewayRowId}/disable` (`ADMIN`): manage customer enforcement gateway registrations and disabled state.
- `POST /audit/checkpoints` & `GET /audit/checkpoints` (`ADMIN`/`FINANCE`/`AUDITOR`): produce and list Ed25519-signed checkpoints over `(tenantId, chainSeq, eventHash, checkpointedAt)` for external WORM export (idempotent per `chain_seq`).
- `GET /obligations` & `POST /obligations` (`ADMIN`/`FINANCE`): register normalized invoice obligations scoped by `(tenant_id, supplier_id, normalized_invoice_ref, billing_period, milestone_key)`.
- `X-Agent-Assertion` replay protection: when a `PRIVATE_KEY_JWT` includes a `jti` claim, it is inserted atomically into `agent_assertion_jtis`; duplicate `jti` values are rejected with `401`.

## Idempotency
Same tenant + key + canonical request returns the original result. Same tenant + key with a different canonical request returns 409 `IDEMPOTENCY_KEY_REUSED`. On idempotent replays of `ALLOW` decisions, `authorizationToken` is omitted (`null`) when the stored receipt's `keyId` differs from the active signing key (preventing re-signing under a rotated key).

## Authorization token
Short-lived signed token includes issuer, audience (integration), tenant, decision ID, transaction hash, mandate ID, issued-at, expiry, unique token ID, and key ID. Store only a hash of the token identifier for replay/consumption tracking. Token is consumed atomically before downstream execution.

Decision tokens and receipt signatures use Ed25519. Signing public keys are retained by key ID in `decision_signing_keys` so both receipts and unexpired tokens issued prior to rotation can still be verified. For local startup, the API creates an ephemeral key when `TRUSTRAIL_AUTHORIZATION_SIGNING_KEY_PKCS8_BASE64` is unset. Production must provide matching PKCS#8 private and X.509 public keys, plus a stable key ID, through the configured key provider. Hosted deployments should connect this signer to KMS/HSM before production use.
