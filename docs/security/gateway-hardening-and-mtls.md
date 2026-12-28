# Gateway Hardening Architecture, mTLS Requirements & Security Invariants

> **Status:** Hardened sandbox architecture — **not** a claim of production readiness. Independent penetration testing, KMS/HSM integration, real bank/ERP connectors, and operational DR drills are still required before handling real funds.

## Before / After Security Invariants

| Security Invariant | Before | After |
|---|---|---|
| Pending cloud confirmations | In-memory `ConcurrentHashMap` (lost on restart) | PostgreSQL transactional outbox (`gateway_confirm_outbox` in `V2`) written atomically in the same DB transaction as outcome updates |
| Concurrent outbox workers | Uncoordinated single map | Lease-based `FOR UPDATE SKIP LOCKED` claiming (`JdbcConfirmationOutbox` + `OutboxWorker`) with exponential backoff and `DEAD_LETTER` after `max_attempts` |
| Downstream execution adapter | Hard-coded `MockFinanceConnector` dependency | `FinanceConnector` interface (`MockFinanceConnector` retained for sandbox/tests) |
| Production transport & flags | No startup guard; HTTP allowed | `GatewayProductionConfigValidator` fails closed when `production-mode=true` unless HTTPS, mTLS (`client-auth=need`), PostgreSQL ledger, non-ephemeral Ed25519 keys, cloud sync, pinned issuer/tenant/key, and bounded staleness are configured |
| Revocation authentication | Shared `X-Gateway-Auth` token; no rollback check | Dedicated `X-Revocation-Auth` credential (must differ from execution `auth-token` in production); rejects cross-tenant, wrong-gateway, and backwards/stale epoch rollbacks |
| Spending ceiling scopes | Flat global ceiling per currency | Atomic hierarchical locks in deterministic order: `GLOBAL` → `ENTITY` → `TENANT` (`gateway_scope_locks`) |

## Required Production mTLS Configuration

When deploying `gateway/customer-enforcement` with `GATEWAY_PRODUCTION_MODE=true`:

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
```

## Residual Risks & Deployment Prerequisites
1. **Real `FinanceConnector` & HSM/KMS:** `MockFinanceConnector` must not be wired in production. Real ERP/bank adapters must verify **both** the cloud JWT and customer-owned Ed25519 co-signature (ideally held in an HSM/KMS).
2. **External Outbox Alerting / Dead-Letter Handling:** Operators must monitor `DEAD_LETTER` rows in `gateway_confirm_outbox` and reconcile them against bank statements.
3. **PGJDBC Upgrade Dependency:** This branch is based on `main` (`94b00e6`). Merge PR #1 (`pgjdbc 42.7.15`) first (or rebase onto it) so `CVE-2026-54291` is resolved on `main` before merging this PR.
4. **Scheduled Worker Activation:** In production, schedule `OutboxWorker.runOnce()` on an appropriate interval and run multiple replicas backed by the same customer PostgreSQL database.
5. **External Secret & Key Rotation:** Rotate `auth-token` and `revocation-auth-token` independently; add multi-key pinning/JWKS overlap before rotating cloud Ed25519 keys.
