# Gateway Hardening Architecture, mTLS Requirements & Security Invariants

> **Status:** Hardened sandbox architecture — **not** a claim of production readiness. Independent penetration testing, KMS/HSM integration, real bank/ERP connectors, and operational DR drills are still required before handling real funds.

## Before / After Security Invariants

| Security Invariant | Before | After |
|---|---|---|
| Pending cloud confirmations | In-memory `ConcurrentHashMap` (lost on restart) | PostgreSQL transactional outbox (`gateway_confirm_outbox` in `V2`) written atomically in the same DB transaction as outcome updates |
| Concurrent outbox workers & scheduling | Uncoordinated single map; manual trigger only | Atomic CTE `UPDATE ... FROM claimed ... FOR UPDATE SKIP LOCKED RETURNING` (`JdbcConfirmationOutbox` + `OutboxWorker`) with exponential backoff, `DEAD_LETTER` tracking, configurable `OutboxScheduler` (`CRITICAL` error alerting), and mandatory `scheduler-enabled=true` in production |
| Downstream execution adapter | Hard-coded `MockFinanceConnector` dependency | `FinanceConnector` interface with `isSimulated()` production guard; `MockFinanceConnector` gated behind `finance-connector.mode=mock` and unconditionally rejected in production mode |
| Signing key protection | Raw Base64 env-var keys; backend silently generated ephemeral keys | `GatewaySigningProvider` / `ExternalKmsGatewaySigner` and `DecisionSigner` hardware-backed/ephemeral flags; Ed25519 pair self-checks; `BackendProductionConfigValidator` & `GatewayProductionConfigValidator` unconditionally reject `provider=env`, ephemeral keys, and non-hardware-backed signers in production mode; `TenantDecisionSignerResolver` supports strict per-tenant AWS KMS isolation |
| Beneficiary-bound PSP connectors | Mock connector only | `StripeFinanceConnector` explicitly separates `connect_transfer` (`POST /v1/transfers`, `acct_*`) vs `payout` (`POST /v1/payouts`, `ba_*`/`card_*`) and `RazorpayXFinanceConnector` binds `beneficiaryFingerprint` → verified `(fund_account_id, mode, purpose)` with `queue_if_low_balance=false`; unmapped beneficiaries fail closed with zero outbound calls |
| Production transport & flags | No startup guard; HTTP allowed | `GatewayProductionConfigValidator` and `BackendProductionConfigValidator` fail closed when `production-mode=true` unless HTTPS, inbound & outbound mTLS (`push-mtls.enabled=true` & `push-mtls.required=true` on backend; `mtls.enabled=true` & `client-auth=need` on gateway), validated PKCS#12 stores, `outbox.scheduler-enabled=true`, non-mock `FinanceConnector`, non-ephemeral signing keys, PostgreSQL ledger, cloud sync, pinned issuer/tenant/key, and bounded staleness are configured |
| Gateway outbound mTLS | No client certificate or cert validation | `MtlsSslContextFactory` loads PKCS#12 stores, requires private-key entry in client keystore, validates X.509 `notBefore`/`notAfter` on all certs and chains, enforces `TLSv1.3`, hot-reloads on mtime/size change without restarting, and fails closed on missing/corrupt/expired/unreadable stores |
| Backend revocation transport | Plaintext HTTP allowed; no outbound mTLS | `GatewayRegistryController` rejects non-HTTPS `endpointUrl` (`422`); `GatewayRevocationPushService` rejects all non-HTTPS URLs, requires `gatewayId`, sends dedicated `X-Revocation-Auth`, and uses reloadable PKCS#12 `TLSv1.3` outbound mTLS via `RevocationMtlsSslContextFactory` (`trustrail.gateway.push-mtls.required=true` enforces startup fail-closed) |
| Revocation authentication | Shared `X-Gateway-Auth` token; no rollback check | Dedicated `X-Revocation-Auth` credential (must differ from execution `auth-token` in production); requires `gatewayId`; rejects cross-tenant, wrong-gateway, and backwards/stale epoch rollbacks |
| Spending ceiling scopes | Flat global ceiling per currency | Atomic hierarchical locks in deterministic order: `GLOBAL` → `ENTITY` → `TENANT` (`gateway_scope_locks`) |
| Certificate identity binding & revocation | Chain + validity dates only | Handshake-time `CertificateTrustVerifier` on both backend and gateway: strict SAN-to-`gatewayId` (DNS or `urn:trustrail:gateway:<id>` URI; CN fallback only when no DNS/URI SANs exist), reloadable local X.509 CRL + SHA-256/serial denylist (fails closed), and `require-peer-identity-binding=true` enforced in backend production mode |
| Dead-letter alerting & controlled recovery | Manual log check only | `DeadLetterAlertDispatcher` sends HMAC-SHA256 signed HTTPS alerts (no redirects, cooldown dedup, immediate re-alert on count increase); `POST /gateway/v1/outbox/dead-letter/{jti}/requeue` atomically requeues ONLY `DEAD_LETTER` confirmations with required `operatorId`/`reason` (never re-executes payments); `GET /gateway/v1/executions/uncertain` lists stuck `UNKNOWN`/`EXECUTING`/`CONSUMED` entries; runbook at [gateway-payment-recovery.md](../runbooks/gateway-payment-recovery.md) |
| Outbound SSRF & redirect protection | HTTPS scheme check only | `EndpointSecurityValidator` shared by `GatewayRegistryController` and `GatewayRevocationPushService`: blocks non-HTTPS, `userInfo`, fragments, `*.local`/`*.internal`, loopback, RFC 1918, cloud metadata (`169.254.0.0/16`, `fe80::/10`), CGNAT, ULA across ALL resolved DNS IPs; enforces exact/suffix `allowed-hosts` allowlist and `HttpClient.Redirect.NEVER` on both backend and gateway; `allow-private-endpoints=true` rejected in production |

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
    finance-connector:
      mode: production # Rejects MockFinanceConnector and any FinanceConnector returning isSimulated()=true
    signing:
      provider: hsm # kms | hsm (rejects env when require-hardware-backed=true)
      require-hardware-backed: true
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
  production-mode: true # Fails closed via BackendProductionConfigValidator
  authorization:
    signing-key-id: prod-ed25519-k1 # Must not start with local-ephemeral-
    require-hardware-backed-signer: true # Recommended in production with HSM/KMS DecisionSigner
  gateway:
    push-auth-token: ${TRUSTRAIL_GATEWAY_PUSH_AUTH_TOKEN} # Must match gateway revocation-auth-token only
    push-mtls:
      enabled: true # Mandatory in production-mode
      required: true # Mandatory in production-mode
      key-store-path: /run/secrets/cloud-revocation-client.p12
      key-store-password: ${TRUSTRAIL_GATEWAY_PUSH_MTLS_KEY_STORE_PASSWORD}
      trust-store-path: /run/secrets/customer-gateway-ca-truststore.p12
      trust-store-password: ${TRUSTRAIL_GATEWAY_PUSH_MTLS_TRUST_STORE_PASSWORD}
```

### Certificate Rotation Requirements
- Mount PKCS#12 files atomically (write temp file, then rename) so readers never observe truncated stores.
- Both `MtlsSslContextFactory` and `RevocationMtlsSslContextFactory` detect file modification time or size changes and swap in a freshly validated `TLSv1.3` `SSLContext` without restarting the JVM.
- If a replacement store is missing, unreadable, corrupt, expired, or lacks a private-key entry, reload throws `IllegalStateException` and fails closed.

### Real `FinanceConnector` & HSM/KMS Implementation Contract
- **Finance connector:** Implement `FinanceConnector` inside the customer environment (`isSimulated()` returning `false`). Verify the customer-owned Ed25519 co-signature over `coSignInput` before releasing funds, enforce strict idempotency on `idempotencyReference`, keep ERP/bank credentials inside the connector boundary, and return `UNKNOWN` on timeouts for deterministic `queryStatus(...)` reconciliation.
- **Reference HTTP connector (`HttpFinanceConnector`):** Activate via `trustrail.gateway.finance-connector.mode=http` and `trustrail.gateway.finance-connector.http.{base-url,bearer-token,trusted-public-key-x509-base64}`. Verifies Ed25519 co-signature locally before any outbound call, forwards `Idempotency-Key`, disables redirects, and maps ambiguous errors (`3xx`/`409`/`5xx`/malformed JSON) to `UNKNOWN`.
- **HSM/KMS co-signer:** Extend `ExternalKmsGatewaySigner` (`isHardwareBacked() == true`) so private key bytes stay inside AWS KMS, GCP Cloud KMS, Azure Managed HSM, or a PKCS#11 HSM, and call `verifySelfTest()` during initialization.
- **AWS KMS Ed25519 signers (Stage 2 & Stage 3):** Activate via `trustrail.gateway.signing.provider=aws-kms` (`AwsKmsGatewaySigner`) and `trustrail.authorization.signing.provider=aws-kms` (`AwsKmsDecisionSigner`). Enforces `ECC_NIST_EDWARDS25519` + `SIGN_VERIFY` + `ED25519_SHA_512` + `MessageType.RAW` (max 4,096 bytes), bounded retry on throttling, local Ed25519 signature verification, fail-closed startup/signing (zero software fallback), mandatory `sts:ExternalId` for Stage 3 backend cross-account `AssumeRole`, and identical-key rejection in `GatewayProductionConfigValidator`. Terraform templates live in [infra/terraform/aws-kms/](../../infra/terraform/aws-kms/README.md). *(AWS XKS supports symmetric encryption keys only and is excluded from the Ed25519 signer path.)*
- **Reference HTTP KMS adapter (`HttpKmsGatewaySigner`):** Activate via `trustrail.gateway.signing.provider=kms-http` and `trustrail.gateway.signing.kms-http.{sign-url,bearer-token,key-id,public-key-x509-base64}`. Delegates Ed25519 signing over HTTPS/mTLS (no redirects) and runs `verifySelfTest()` at startup so mismatched or tampered remote keys fail closed. Both HTTP classes are reference contracts, **not** vendor-certified bank or HSM SDKs.

## Residual Risks & Deployment Prerequisites
1. **Real `FinanceConnector` & HSM/KMS Clients Still Customer-Provided:** This repository now enforces the production boundary and startup rejection of mocks/ephemeral keys, but it does not ship a live bank/ERP adapter or cloud-vendor KMS/HSM SDK implementation.
2. **Operational Alert Wiring:** `OutboxScheduler` logs `ERROR CRITICAL`, dispatches optional HMAC-SHA256 signed HTTPS alerts (`trustrail.gateway.outbox.alert-webhook-url`), and exposes `/gateway/v1/outbox/dead-letter`, `/requeue`, and `/gateway/v1/executions/uncertain`. Operators must connect the webhook URL to live paging (PagerDuty/Opsgenie/SIEM) and follow [gateway-payment-recovery.md](../runbooks/gateway-payment-recovery.md).
3. **Online Revocation & Network Egress:** Both mTLS factories enforce local reloadable X.509 CRL files and SHA-256/serial denylists plus handshake-time SAN-to-`gatewayId` identity binding. Online OCSP stapling / CA CRL distribution refresh and L3/L4 egress firewalling (defense-in-depth alongside `EndpointSecurityValidator` and `allowed-hosts`) remain deployment-level infrastructure controls.
4. **External Secret & Key Rotation:** Rotate `auth-token` and `revocation-auth-token` independently; add multi-key pinning/JWKS overlap before rotating cloud Ed25519 keys.
5. **Repository Visibility & PR Hygiene:** Keep the repository private while under active security hardening; coordinate PR #1, PR #2, and Phase 1 merge/rebase order cleanly.
