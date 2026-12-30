# TrustRail Production Readiness Gate

> **Current Gate Verdict: NO-GO for real-money production.**
> All automated security hardening and P1/P2 remediation controls pass CI with clean Semgrep, Trivy, and Terraform validation, **but** live AWS KMS verification, live bank/PSP sandbox onboarding, operational paging, bank statement reconciliation, independent penetration testing, and DR drills remain mandatory pre-launch blockers.

## 1. PR & Release History

| PR | Branch → Base | Status | Scope |
|---|---|---|---|
| [#1](https://github.com/Maniravi-repo/trustrail/pull/1) | `fix/ci-pgjdbc-and-gateway-it` → `main` | Closed (superseded by #2) | Early `pgjdbc 42.7.15` + gateway PG IT |
| [#2](https://github.com/Maniravi-repo/trustrail/pull/2) | `harden/gateway-outbox-ceilings-mtls` → `main` | Merged (`ff11f4a`) | Transactional outbox, atomic CTE workers, `OutboxScheduler`, `pgjdbc 42.7.15`, `gatewayId` & `X-Revocation-Auth`, hierarchical ceilings, mTLS & hot rotation |
| [#3](https://github.com/Maniravi-repo/trustrail/pull/3) | `harden/phase1-prod-guards-and-signer` → `main` | Merged (`8ec6bfb`) | `BackendProductionConfigValidator`, prod revocation mTLS, `FinanceConnector.isSimulated()`, `GatewaySigningProvider` |
| [#4](https://github.com/Maniravi-repo/trustrail/pull/4) | `harden/phase2-identity-revocation-ssrf` → `main` | Merged (`da1f7bf`) | `CertificateTrustVerifier` (SAN pinning + CRL/denylist), `EndpointSecurityValidator` (SSRF + allowlist), `Redirect.NEVER` |
| [#5](https://github.com/Maniravi-repo/trustrail/pull/5) | `harden/phase3-ops-resilience` → `main` | Merged (`e65104c`) | `DeadLetterAlertDispatcher`, safe `requeueDeadLetter`, `GET /executions/uncertain`, [recovery runbook](../runbooks/gateway-payment-recovery.md) |
| [#6](https://github.com/Maniravi-repo/trustrail/pull/6) | `harden/phase4-release-governance` → `main` | Merged (`72e1f47`) | SHA-pinned Node 24/v6/v7 Actions, initial Production Readiness Gate |
| [#7](https://github.com/Maniravi-repo/trustrail/pull/7) | `feat/reference-http-connector-and-kms-contract` → `main` | Merged (`cb74672`) | `HttpFinanceConnector`, `HttpKmsGatewaySigner`, contract tests |
| [#8](https://github.com/Maniravi-repo/trustrail/pull/8) | `feat/e2e-sandbox-and-ops-ui` → `main` | Merged (`216aa57`) | `infra/e2e-sandbox/`, `Gateway Ops` UI tab |
| [#9](https://github.com/Maniravi-repo/trustrail/pull/9) | `feat/aws-kms-ed25519-signers` → `main` | Merged (`001905c`) | `AwsKmsSigningClient`, `AwsKmsGatewaySigner`, `AwsKmsDecisionSigner`, Terraform `aws-kms` module |
| [#10](https://github.com/Maniravi-repo/trustrail/pull/10) | `feat/stripe-finance-connector` → `main` | Merged (`f70e112`) | `StripeFinanceConnector` (`sk_live_` guard, `Idempotency-Key`, contract tests) |
| [#11](https://github.com/Maniravi-repo/trustrail/pull/11) | `feat/razorpayx-finance-connector` → `main` | Merged (`8ae50b7`) | `RazorpayXFinanceConnector` (`rzp_live_` guard, `X-Payout-Idempotency`, contract tests) |
| [#12](https://github.com/Maniravi-repo/trustrail/pull/12) | `harden/review-p1-p2-remediation` → `main` | Merged (`4cf21d5`) | Mandatory prod hardware-backed signers, Terraform Stage 3 IAM fix, `TenantDecisionSignerResolver`, duplicate-key checks, beneficiary change/revoke lifecycle, signed mTLS beneficiary sync, opt-in AWS KMS ITs, Terraform CI validation |
| [#13](https://github.com/Maniravi-repo/trustrail/pull/13) | `harden/phase4-beneficiary-lifecycle` → `main` | Merged (`e6209cc`) | Phase 4: transactional `beneficiary_sync_outbox` (`V12`) with backoff/DLQ/alerts + `BeneficiarySyncOutboxScheduler`, explicit gateway acknowledgment & signed `activatesAt` cooling-off (`V4`), fail-closed missing-state rejection in `DualRootEnforcer`, mandatory `supplierId` binding & disabled unbound `execute()` on Stripe/RazorpayX |
| [#14](https://github.com/Maniravi-repo/trustrail/pull/14) | `harden/prod-scheduler-guard-and-staging-manifests` → `main` | Merged (`917014e`) | Mandatory `beneficiary-sync.scheduler-enabled=true` in `BackendProductionConfigValidator`, staging production manifest templates & pilot checklist (`infra/staging/`) |
| [#15](https://github.com/Maniravi-repo/trustrail/pull/15) | `docs/sync-openapi-and-residual-risks` → `main` | Merged (`b31a8c6`) | Sync `openapi.yaml`, `api-contract.md` (5 Phase 4 beneficiary/outbox endpoints), and `residual-risks.md` (`RR-007`/`RR-008`) with current `main` |
| [#16](https://github.com/Maniravi-repo/trustrail/pull/16) | `docs/mark-pr15-merged` → `main` | Merged (`ef35c89`) | Record PR #15 merge & branch-protection status |
| [#17](https://github.com/Maniravi-repo/trustrail/pull/17) | `fix/runtime-auth-heartbeat-rotation` → `main` | Merged (`f3f047e`) | `N-01`/`F-10` periodic revocation heartbeat + mandate revoke push, `N-02` OAuth2 `client_credentials` refresh, `F-19` clean `application-file.yml`, `F-21` multi-key cloud pinning, `F-02` customer-local allowlists |
| [#18](https://github.com/Maniravi-repo/trustrail/pull/18) | `fix/db-rls-resolution-connectors-agent-supplier` → `main` | Merged (`cf6dce0`) | `F-05` `RuntimeDbRoleGuard` + `trustrail_app` `NOSUPERUSER NOBYPASSRLS` compose role, `N-03`/`N-05`/`F-15` dual-controlled `FAILED` release + reject/expire (`V13`), `N-04`/`F-06` PSP `TR-...` lookup, `F-11` mandatory `jti` + `req_hash`, `F-12` server-side supplier HMAC + mandatory `evidenceReference` |
| [#19](https://github.com/Maniravi-repo/trustrail/pull/19) | `fix/pkce-reconciliation-webhooks-docs` → `main` | Current PR | `F-20` frontend OAuth 2.0 Authorization Code + PKCE (S256), `F-22` dual-controlled `FAILED` reconciliation rail reset (`V14`), `F-23` per-tenant HTTPS-only webhooks + scheduler (`V14`), honest `F-09`/`F-24` residual-risk sync |

## 2. Gate Criteria Status

### Automated Controls (Verified in CI on PostgreSQL 17)

| Area | Control | Status | Evidence |
|---|---|---|---|
| Supply chain | `pgjdbc 42.7.15` (`CVE-2026-54291` fixed), SHA-pinned GitHub Actions, Trivy `HIGH,CRITICAL`, Semgrep `326` rules | **PASS** | `0` Trivy vulns, `0` Semgrep findings |
| Terraform IaC | `infra/terraform/aws-kms` split `kms:DescribeKey`/`GetPublicKey` vs `kms:Sign` (`ED25519_SHA_512`), Stage 3 role-only key policy | **PASS** | CI `terraform` job (`fmt -check`, `init -backend=false`, `validate`) |
| Outbox & concurrency | Atomic CTE `FOR UPDATE SKIP LOCKED`, exponential backoff, restart recovery, `DEAD_LETTER` tracking, mandatory prod `OutboxScheduler` | **PASS** | `JdbcExecutionLedgerIntegrationTest` (`7/7`), `GatewayProductionStartupTest` (`3/3`) |
| Dual-root & ceilings | Ed25519 co-signature, canonical hash binding, hierarchical `GLOBAL → ENTITY → TENANT` locks, replay protection, identical-key rejection | **PASS** | `DualRootEnforcerTest` (`9/9`), `JdbcExecutionLedgerIntegrationTest` (`7/7`) |
| Mandatory hardware-backed signers & schedulers | Production mode unconditionally rejects `provider=env` and any non-hardware-backed signer on both backend & gateway (even if `require-hardware-backed=false`), plus mandates `outbox.scheduler-enabled=true` (gateway) and `beneficiary-sync.scheduler-enabled=true` (backend) | **PASS** | `GatewayProductionStartupTest`, `BackendProductionConfigValidatorTest` |
| Tenant-scoped KMS resolution | `TenantDecisionSignerResolver` maps authenticated `tenantId` → dedicated `AwsKmsDecisionSigner`; rejects duplicate `keyArn`, `publicKey`, and `keyId` (default-to-tenant & tenant-to-tenant); enforces `require-tenant-isolated-keys=true` in prod | **PASS** | `TenantDecisionSignerResolverTest`, `BackendProductionConfigValidatorTest` |
| Phase 4 beneficiary lifecycle & durable sync | `V12` transactional `beneficiary_sync_outbox` (RLS, atomic CTE `SKIP LOCKED`, exponential backoff, `DEAD_LETTER` + `CRITICAL` incident/alert, explicit `BeneficiaryAckResponse`); `verifyBankAccount()` emits signed `ACTIVE` with `activatesAt` cooling-off and reports `paymentReady=false` until synced & cooled off; `DualRootEnforcer` fails closed on missing/stale/superseded/`PENDING`/`REVOKED`/cooling-off/mismatched state before consume & connector | **PASS** | `TrustRailAcceptanceIntegrationTest`, `BeneficiarySyncPushTest`, `BeneficiarySyncEnforcementTest`, `JdbcExecutionLedgerIntegrationTest` |
| Mandatory supplier-bound PSP rails | RazorpayX (`fund_account_id [fa_*]`, `mode`, `purpose`, `queue_if_low_balance=false`) and Stripe (`connect_transfer` `/v1/transfers` `acct_*`, `payout` `/v1/payouts` `ba_*`/`card_*`) require non-blank `supplierId` at startup & runtime; legacy unbound `execute()` unconditionally throws `SecurityException` | **PASS** | `RazorpayXFinanceConnectorTest`, `StripeFinanceConnectorTest` |
| Transport, identity & SSRF | HTTPS-only, live `TLSv1.3` mTLS, SAN-to-`gatewayId` pinning, reloadable CRL/denylist, DNS/IP SSRF blocking, `Redirect.NEVER` | **PASS** | `MtlsSslContextFactoryTest`, `GatewayRevocationPushServiceTest`, `EndpointSecurityValidatorTest`, `GatewayIdentityAndRevocationTest` |
| Multi-tenant & RLS | PostgreSQL `FORCE RLS` + acceptance suite | **PASS** | `TrustRailAcceptanceIntegrationTest` (`17/17`) |

### Mandatory Pre-Production Blockers (Still Open — NO-GO)

| Blocker | Owner | Required Evidence Before Go-Live |
|---|---|---|
| **Live AWS KMS opt-in IT execution** (`AwsKmsDecisionSignerIT`, `AwsKmsGatewaySignerIT`) | Platform / Security | Passing run with `TRUSTRAIL_RUN_AWS_KMS_IT=true` against real `ECC_NIST_EDWARDS25519` keys (and Stage 3 cross-account `AssumeRole` + `ExternalId`) |
| **Live Stripe / RazorpayX / bank sandbox integration** | Customer / Platform | End-to-end sandbox execution using real verified `acct_*`/`ba_*`/`fa_*` destinations and independent statement reconciliation |
| **Production config manifests** (`infra/staging/`) | SRE / DevOps | Templates committed; populate secrets and verify staging startup test with all mandatory flags enabled |
| **Live DLQ paging & bank statement reconciliation** | SRE / Treasury | Test alert delivered to PagerDuty/Opsgenie/SIEM + reconciliation SLA verified |
| **Online revocation & L3/L4 egress firewall** | Network / Security | OCSP stapling or automated CRL refresh + outbound CIDR firewall rules |
| **Repository visibility** | Repo Admin | Currently `PUBLIC` (keeps GitHub Free 6-check branch protection active). Switching back to `PRIVATE` disables branch protection until upgraded to GitHub Pro/Team |
| **Independent penetration test & DR drill** | External / SRE | Signed pentest report with zero open Critical/High findings + failover drill |
| **Branch protection (multi-reviewer)** | Maintainers | All 6 CI checks (`backend`, `customer-gateway`, `frontend`, `sdk-typescript`, `security-scans`, `terraform`) are required on `main` (`strict: true`, `approvals: 1`); enable `enforce_admins: true` and `2` approvals when a second maintainer joins |
