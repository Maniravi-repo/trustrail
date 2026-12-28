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
| Gateway crash / lost confirmation / silent DLQ | PostgreSQL transactional outbox (`gateway_confirm_outbox`), atomic CTE `FOR UPDATE SKIP LOCKED` workers, exponential backoff, mandatory `OutboxScheduler`, HMAC-SHA256 signed HTTPS dead-letter webhooks (`DeadLetterAlertDispatcher`), audited `DEAD_LETTER` confirmation requeue, and uncertain-execution listing/reconciliation |
| Unauthorized / rolled-back / sniffed revocation | HTTPS-only registration and push (`GatewayRegistryController` + `GatewayRevocationPushService`), reloadable `TLSv1.3` outbound mTLS (`RevocationMtlsSslContextFactory`), dedicated `X-Revocation-Auth` credential, required `gatewayId`, pinned `tenantId`, monotonic epoch enforcement |
| Concurrent multi-scope overspend | Deterministic hierarchical locking (`GLOBAL` → `ENTITY` → `TENANT`) in `gateway_scope_locks` |
| Insecure production gateway boot | `GatewayProductionConfigValidator` enforcing HTTPS, inbound mTLS (`client-auth=need`), outbound mTLS (`mtls.enabled=true` with validated PKCS#12 stores), mandatory `outbox.scheduler-enabled=true`, rejection of `MockFinanceConnector` / simulated connectors, non-ephemeral signing provider (and HSM/KMS when `require-hardware-backed=true`), `postgres` ledger, and mandatory cloud sync |
| Certificate spoofing / revocation / SSRF | Handshake-time `CertificateTrustVerifier` (SAN-to-`gatewayId` pinning, reloadable local CRL & fingerprint/serial denylist), `EndpointSecurityValidator` (blocks private/loopback/metadata/dual-homed DNS IPs and enforces `allowed-hosts`), and `HttpClient.Redirect.NEVER` |
| Insecure production backend boot | `BackendProductionConfigValidator` enforcing `push-mtls.enabled=true`, `push-mtls.required=true`, `require-peer-identity-binding=true`, `allow-private-endpoints=false`, validated PKCS#12 stores, non-blank `push-auth-token`, non-ephemeral Ed25519 `DecisionSigner`, and HSM/KMS when `require-hardware-backed-signer=true` |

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
