# TrustRail Production Deployment Guide

## 1. Separate Trust Domains
- **Cloud Control Plane (`backend/`)**: OIDC, Agent Passport, IntentLock, PolicyEvaluator, VerifyMe, Ed25519 receipt signing, audit, and reconciliation.
- **Customer Enforcement Gateway (`gateway/customer-enforcement/`)**: Deployed inside the customer network with payment credentials kept strictly in the customer's secret manager (AWS Secrets Manager / Azure Key Vault / HashiCorp Vault).

## 2. Production Signer Wiring (KMS / HSM)
Implement `com.trustrail.api.authorization.DecisionSigner` (Cloud) and replace `GatewaySigner` (Customer) to delegate Ed25519/ECDSA signing to AWS KMS, GCP Cloud KMS, Azure Key Vault HSM, or PKCS#11 HSM so private keys never leave hardware boundaries.

## 3. Multi-Node HA Gateway Mode
Set `trustrail.gateway.ledger-mode=postgres` with a dedicated customer PostgreSQL database (separate from the Cloud DB) so `JdbcExecutionLedger` enforces linearizable daily ceilings, epoch floors, and one-time `jti` consumption across replicas.

## 4. Mandatory Network & Security Controls
- Terminate **mTLS** in front of `/gateway/v1/**` in addition to `X-Gateway-Auth`.
- Use a non-superuser, `NOBYPASSRLS` PostgreSQL role for Cloud API traffic (with `INSERT, SELECT` only on `audit_events`).
- Set `TRUSTRAIL_LOCAL_HELPERS_ENABLED=false`, `TRUSTRAIL_WEBAUTHN_REQUIRE_ENROLLMENT_GRANT=true`, and `TRUSTRAIL_SUPPLIER_COOLING_OFF_SECONDS=86400`.
- Export signed checkpoints from `POST /api/v1/audit/checkpoints` to external WORM/Object-Lock storage on a schedule.
- Block direct agent-to-ERP/bank network paths and verify all legacy SFTP/portal payout channels are inventoried and monitored via `POST /api/v1/reconciliation/bank-feed`.
