# TrustRail Local E2E mTLS Sandbox

> **Local Sandbox Only.** Generated certificates, keys, and tokens are strictly for local demos and contract testing — never for production funds.

## Components
- **`postgres-gateway`**: PostgreSQL 17 backing the transactional outbox & hierarchical ceiling locks.
- **`mock-services`**: zero-dependency Node.js 22 `TLSv1.3` mTLS server providing:
  - Mock ERP/Bank (`https://mock-bank:8443/payments`, `GET /payments/:ref`) verifying Ed25519 co-signatures.
  - Mock KMS/HSM signer (`https://mock-kms:8444/kms/sign`, `GET /kms/public-key`) holding its Ed25519 private key in memory only.
  - Mock DLQ webhook receiver (`https://mock-bank:8443/alerts/dlq`) verifying HMAC-SHA256 alert signatures.
- **`gateway`**: `gateway/customer-enforcement` wired with `ledger-mode=postgres`, `outbox.scheduler-enabled=true`, `mtls.enabled=true`, `finance-connector.mode=http`, and `signing.provider=kms-http`.

## Quick Start

1. Generate sandbox PKCS#12 stores & `.env.sandbox` (requires JDK `keytool` + `openssl`):
   - Windows: `./infra/e2e-sandbox/generate-certs.ps1`
   - Linux/macOS: `./infra/e2e-sandbox/generate-certs.sh`
2. Start `mock-services` and fetch the ephemeral KMS public key:
   ```bash
   docker compose --env-file infra/e2e-sandbox/generated/.env.sandbox -f infra/e2e-sandbox/compose.yaml up -d postgres-gateway mock-services
   curl --cacert infra/e2e-sandbox/generated/ca.pem --cert-type P12 --cert infra/e2e-sandbox/generated/gateway-client.p12:sandbox-only-changeit https://localhost:8444/kms/public-key
   ```
3. Set `GATEWAY_SIGNING_KMS_HTTP_PUBLIC_KEY_X509_BASE64` and launch `gateway`:
   ```bash
   docker compose --env-file infra/e2e-sandbox/generated/.env.sandbox -f infra/e2e-sandbox/compose.yaml up --build gateway
   ```
4. Run the smoke test:
   ```powershell
   ./infra/e2e-sandbox/smoke-test.ps1
   ```
