# TrustRail v0.1 Threat Model

## Assets
Tenant data; agent credentials/public-key metadata; mandates and signing keys; supplier bank-account fingerprints; authorization tokens; approval challenges; decision and execution evidence.

## Threat actors
Compromised or malicious agent; malicious tenant user; compromised integration; cross-tenant attacker; replaying client; insider with excessive privilege; compromised signing key; database/log operator.

## Principal threats and controls
| Threat | Control |
|---|---|
| Agent impersonation | Dedicated service identity, private-key client auth or mTLS, credential rotation/revocation |
| Agent exceeds delegated scope | Mandate scope and deterministic policy evaluation |
| Supplier account substitution | Verified account fingerprint and exact account binding |
| Cross-tenant data access | Auth-derived tenant context, tenant-scoped queries, PostgreSQL RLS, negative isolation tests |
| Replay/double execution | Idempotency, short expiry, unique token hash, atomic one-time consumption |
| Approval spoofing/reuse | OIDC + WebAuthn step-up; approval bound to transaction hash; separation of duties |
| Tampering with receipts | Asymmetric signatures, key IDs, canonical payloads |
| Audit alteration | Append-only DB permissions, hash chaining, external immutable export |
| Signing-key compromise | KMS/HSM, restricted IAM, rotation, alerting, revocation and verification-key history |
| Sensitive data leakage | No full bank account numbers; redacted logs; encryption and least privilege |
| Policy/config tampering | Versioned policies, privileged change workflow, audit events |
| Denial of service | Rate limits, request bounds, timeouts, monitoring, circuit breakers |
| Gateway crash / lost confirmation | PostgreSQL transactional outbox (`gateway_confirm_outbox`), `FOR UPDATE SKIP LOCKED` lease workers, exponential backoff, `DEAD_LETTER` tracking |
| Unauthorized / rolled-back revocation | Dedicated `X-Revocation-Auth` credential, pinned `tenantId`/`gatewayId`, monotonic epoch enforcement |
| Concurrent multi-scope overspend | Deterministic hierarchical locking (`GLOBAL` → `ENTITY` → `TENANT`) in `gateway_scope_locks` |
| Insecure production gateway boot | `GatewayProductionConfigValidator` enforcing HTTPS, mTLS (`client-auth=need`), `postgres` ledger, non-ephemeral keys, and mandatory cloud sync |

## Security requirements
- Fail closed for financial authorization when a mandatory control is unavailable.
- Do not let agents create mandates, approve transactions, or confirm execution.
- Separate administrative, finance, approver, and auditor roles.
- Enforce MFA/passkeys for high-risk approvals and privileged administration.
- Do not place secrets or private keys in source, database, logs, or client bundles.
- Use TLS; encrypt persistent storage and backups.
- Sanitize all audit/event payloads and logs.
- Conduct dependency, SAST, DAST, tenant-isolation, and penetration testing before production.

## Out of scope
TrustRail v0.1 does not detect deepfakes, verify identity documents, initiate payments, or guarantee fraud prevention. It integrates with trusted upstream verification and downstream finance systems.
