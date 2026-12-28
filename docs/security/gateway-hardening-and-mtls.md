# Gateway Hardening Architecture, mTLS Requirements & Security Invariants

> **Status:** Hardened sandbox architecture — **not** a claim of production readiness. Independent penetration testing, KMS/HSM integration, real bank/ERP connectors, and operational DR drills are still required before handling real funds.

## Before / After Security Invariants

| Security Invariant | Before | After |
|---|---|---|
| Pending cloud confirmations | In-memory `ConcurrentHashMap` (lost on restart) | PostgreSQL transactional outbox (`gateway_confirm_outbox` in `V2`) written atomically in the same DB transaction as outcome updates |
| Concurrent outbox workers & scheduling | Uncoordinated single map; manual trigger only | Atomic CTE `UPDATE ... FROM claimed ... FOR UPDATE SKIP LOCKED RETURNING` (`JdbcConfirmationOutbox` + `OutboxWorker`) with exponential backoff, `DEAD_LETTER` tracking, configurable `OutboxScheduler` (`CRITICAL` error alerting), and mandatory `scheduler-enabled=true` in production |
| Downstream execution adapter | Hard-coded `MockFinanceConnector` dependency | `FinanceConnector` interface (`MockFinanceConnector` retained for sandbox/tests) |
| Production transport & flags | No startup guard; HTTP allowed | `GatewayProductionConfigValidator` fails closed when `production-mode=true` unless HTTPS, inbound mTLS (`client-auth=need`), **outbound mTLS (`trustrail.gateway.mtls.enabled=true` with valid PKCS#12 client keystore & CA truststore)**, **`trustrail.gateway.outbox.scheduler-enabled=true`**, PostgreSQL ledger, non-ephemeral Ed25519 keys, cloud sync, pinned issuer/tenant/key, and bounded staleness are configured |
| Gateway outbound mTLS | No client certificate or cert validation | `MtlsSslContextFactory` loads PKCS#12 stores, requires private-key entry in client keystore, validates X.509 `notBefore`/`notAfter` on all certs and chains, enforces `TLSv1.3`, hot-reloads on mtime/size change without restarting, and fails closed on missing/corrupt/expired/unreadable stores |
| Backend revocation transport | Plaintext HTTP allowed; no outbound mTLS | `GatewayRegistryController` rejects non-HTTPS `endpointUrl` (`422`); `GatewayRevocationPushService` rejects all non-HTTPS URLs, requires `gatewayId`, sends dedicated `X-Revocation-Auth`, and uses reloadable PKCS#12 `TLSv1.3` outbound mTLS via `RevocationMtlsSslContextFactory` (`trustrail.gateway.push-mtls.required=true` enforces startup fail-closed) |
| Revocation authentication | Shared `X-Gateway-Auth` token; no rollback check | Dedicated `X-Revocation-Auth` credential (must differ from execution `auth-token` in production); requires `gatewayId`; rejects cross-tenant, wrong-gateway, and backwards/stale epoch rollbacks |
| Spending ceiling scopes | Flat global ceiling per currency | Atomic hierarchical locks in deterministic order: `GLOBAL` → `ENTITY` → `TENANT` (`gateway_scope_locks`) |

## Required Production Deployment Configuration

### Customer Enforcement Gateway (`GATEWAY_PRODUCTION_MODE=true`)

```yaml
server:
  ssl:
    enabled: true
    client-auth: need
    key-store: file:/run/secrets/gateway-tls.p12
    key-store-type: PKCS12
    key-store-password: ${GATEWAY_TLS_KEYSTORE_PASSWORD}
    trust-store: file:/run/secrets/cloud-ca-truststore.p12
    trust-store-type: PKCS12
    trust-store-password: ${GATEWAY_TLS_TRUSTSTORE_PASSWORD}

trustrail:
  gateway:
    production-mode: true
    ledger-mode: postgres
    allow-ephemeral-file-ledger: false
    allow-ephemeral-signing-key: false
    require-cloud-sync: true
    cloud-base-url: https://api.trustrail.example
    max-revocation-staleness-seconds: 30
    outbox:
      scheduler-enabled: true # Required in production; startup fails closed if false
      poll-interval-ms: 5000
      batch-size: 25
    mtls:
      enabled: true # Required in production; startup fails closed if false or invalid
      key-store-path: /run/secrets/gateway-client.p12
      key-store-password: ${GATEWAY_MTLS_KEY_STORE_PASSWORD}
      trust-store-path: /run/secrets/cloud-ca-truststore.p12
      trust-store-password: ${GATEWAY_MTLS_TRUST_STORE_PASSWORD}
```

### TrustRail Cloud API — Revocation Push (`backend`)

```yaml
trustrail:
  gateway:
    push-auth-token: ${TRUSTRAIL_GATEWAY_PUSH_AUTH_TOKEN} # Must match gateway revocation-auth-token only
    push-mtls:
      enabled: true # Enable outbound TLSv1.3 mTLS to customer gateways
      required: true # Recommended in production: fail closed on startup if disabled
      key-store-path: /run/secrets/cloud-revocation-client.p12
      key-store-password: ${TRUSTRAIL_GATEWAY_PUSH_MTLS_KEY_STORE_PASSWORD}
      trust-store-path: /run/secrets/customer-gateway-ca-truststore.p12
      trust-store-password: ${TRUSTRAIL_GATEWAY_PUSH_MTLS_TRUST_STORE_PASSWORD}
```

### Certificate Rotation Requirements
- Mount PKCS#12 files atomically (write temp file, then rename) so readers never observe truncated stores.
- Both `MtlsSslContextFactory` and `RevocationMtlsSslContextFactory` detect file modification time or size changes and swap in a freshly validated `TLSv1.3` `SSLContext` without restarting the JVM.
- If a replacement store is missing, unreadable, corrupt, expired, or lacks a private-key entry, reload throws `IllegalStateException` and fails closed.

## Residual Risks & Deployment Prerequisites
1. **Real `FinanceConnector` & HSM/KMS:** `MockFinanceConnector` must not be wired in production. Real ERP/bank adapters must verify **both** the cloud JWT and customer-owned Ed25519 co-signature (ideally held in an HSM/KMS).
2. **External Outbox Alerting / Dead-Letter Monitoring:** `OutboxScheduler` logs `ERROR CRITICAL` when `DEAD_LETTER` records exist and exposes `GET /gateway/v1/outbox/dead-letter`. Operators must wire log-based/metric alerting to page on-call and reconcile dead-letter items against bank statements.
3. **Backend mTLS Enforcement Default:** `trustrail.gateway.push-mtls.enabled` and `required` default to `false` for local dev/unit tests. Production manifests **must** set both to `true`.
4. **Certificate Revocation & Pinning:** `MtlsSslContextFactory` and `RevocationMtlsSslContextFactory` validate X.509 time validity and CA trust chains, but do not yet perform OCSP/CRL checks or SAN/CN allowlist pinning per `gatewayId`.
5. **External Secret & Key Rotation:** Rotate `auth-token` and `revocation-auth-token` independently; add multi-key pinning/JWKS overlap before rotating cloud Ed25519 keys.
6. **SSRF Hardening on Gateway URLs:** `GatewayRegistryController` and `GatewayRevocationPushService` enforce `https://`, but production deployments should additionally restrict egress to approved customer CIDRs/domains via egress firewall rules.
7. **Repository Visibility & PR Overlap:** Keep the repository private while under active security hardening. PR #1 and PR #2 both pin `pgjdbc 42.7.15` and configure CI PostgreSQL `17`; coordinate merge/rebase order during review.
