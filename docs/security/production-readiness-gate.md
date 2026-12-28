# TrustRail Production Readiness Gate

> **Current Gate Verdict: NO-GO for real-money production.**
> All automated security hardening phases (PR #2 through Phase 4) pass CI with clean Semgrep and Trivy scans, **but** customer-side real ERP/bank integration, HSM/KMS vendor adapters, operational paging, repository visibility hardening, independent penetration testing, and DR drills remain mandatory pre-launch blockers.

## 1. Stacked PR Integration Plan

| Order | PR | Branch → Base | Scope | Recommended Action |
|---|---|---|---|---|
| 0 | [#1](https://github.com/Maniravi-repo/trustrail/pull/1) | `fix/ci-pgjdbc-and-gateway-it` → `main` | Early `pgjdbc 42.7.15` + gateway PG IT fix | **Superseded by PR #2** — close once PR #2 merges (do not duplicate merge) |
| 1 | [#2](https://github.com/Maniravi-repo/trustrail/pull/2) | `harden/gateway-outbox-ceilings-mtls` → `main` | Transactional outbox, atomic CTE workers, `OutboxScheduler`, `pgjdbc 42.7.15`, required `gatewayId` & `X-Revocation-Auth`, hierarchical ceilings, HTTPS/mTLS transport & hot rotation | Review & merge first |
| 2 | [#3](https://github.com/Maniravi-repo/trustrail/pull/3) | `harden/phase1-prod-guards-and-signer` → PR #2 | `BackendProductionConfigValidator`, mandatory prod revocation mTLS, `FinanceConnector.isSimulated()` & `MockFinanceConnector` rejection, `GatewaySigningProvider` & `ExternalKmsGatewaySigner` | Retarget to `main`, review & merge |
| 3 | [#4](https://github.com/Maniravi-repo/trustrail/pull/4) | `harden/phase2-identity-revocation-ssrf` → PR #3 | `CertificateTrustVerifier` (SAN-to-`gatewayId` pinning + reloadable CRL/denylist), `EndpointSecurityValidator` (SSRF + dual-homed DNS + allowlist), `HttpClient.Redirect.NEVER` | Retarget to `main`, review & merge |
| 4 | [#5](https://github.com/Maniravi-repo/trustrail/pull/5) | `harden/phase3-ops-resilience` → PR #4 | `DeadLetterAlertDispatcher` (HMAC-SHA256 webhook + cooldown), safe `requeueDeadLetter` API, `GET /gateway/v1/executions/uncertain`, [recovery runbook](../runbooks/gateway-payment-recovery.md) | Retarget to `main`, review & merge |
| 5 | #6 | `harden/phase4-release-governance` → PR #5 | SHA-pinned Node 24/v6/v7 GitHub Actions upgrades, this Production Readiness Gate | Retarget to `main`, review & merge |

## 2. Gate Criteria Status

### Automated Controls (Verified in CI on PostgreSQL 17)

| Area | Control | Status | Evidence |
|---|---|---|---|
| Supply chain | `pgjdbc 42.7.15` (`CVE-2026-54291` fixed), SHA-pinned GitHub Actions, Trivy `HIGH,CRITICAL`, Semgrep `326` rules | **PASS** | `0` Trivy vulns, `0` Semgrep findings |
| Outbox & concurrency | Atomic CTE `FOR UPDATE SKIP LOCKED`, exponential backoff, restart recovery, `DEAD_LETTER` tracking, mandatory prod `OutboxScheduler` | **PASS** | `JdbcExecutionLedgerIntegrationTest` (`6/6`), `GatewayProductionStartupTest` (`3/3`) |
| Dual-root & ceilings | Ed25519 co-signature, canonical hash binding, hierarchical `GLOBAL → ENTITY → TENANT` locks, replay protection | **PASS** | `DualRootEnforcerTest` (`9/9`), `JdbcExecutionLedgerIntegrationTest` (`6/6`) |
| Transport & mTLS | HTTPS-only, live `TLSv1.3` mTLS, cert validity/private-key validation, hot rotation without restart, backend `push-mtls.enabled=true` & `required=true` | **PASS** | `MtlsSslContextFactoryTest` (`1/1`), `GatewayRevocationPushServiceTest` (`2/2`), `BackendProductionConfigValidatorTest` (`1/1`) |
| Mock & signer guards | `MockFinanceConnector` and `isSimulated()=true` rejected in prod; ephemeral keys & mismatched Ed25519 pairs rejected; `require-hardware-backed` gate | **PASS** | `GatewayProductionStartupTest` (`3/3`), `BackendProductionConfigValidatorTest` (`1/1`) |
| Identity, revocation & SSRF | Handshake-time SAN-to-`gatewayId` pinning, reloadable CRL + SHA-256/serial denylist, DNS/IP SSRF blocking (incl. metadata & dual-homed), `Redirect.NEVER` | **PASS** | `EndpointSecurityValidatorTest` (`1/1`), backend & gateway `GatewayIdentityAndRevocationTest` (`1/1` each) |
| Ops resilience | HMAC-SHA256 DLQ webhook alerts with cooldown, audited `requeueDeadLetter` (confirmation only), `GET /executions/uncertain`, recovery runbook | **PASS** | `OperationalResilienceTest` (`2/2`), `JdbcExecutionLedgerIntegrationTest` (`6/6`) |
| Multi-tenant & RLS | PostgreSQL `FORCE RLS` + acceptance suite | **PASS** | `TrustRailAcceptanceIntegrationTest` (`15/15`) |

### Mandatory Pre-Production Blockers (Still Open — NO-GO)

| Blocker | Owner | Required Evidence Before Go-Live |
|---|---|---|
| **Real `FinanceConnector` adapter** (ERP/bank API, co-signature check, idempotent execution, `queryStatus`) | Customer / Platform | Code review + sandbox bank integration tests (`isSimulated() == false`) |
| **Vendor HSM/KMS signer adapters** (`ExternalKmsGatewaySigner` & hardware-backed `DecisionSigner`) | Platform / Security | Non-exportable key attestation + startup `verifySelfTest()` logs |
| **Production config manifests** (`production-mode=true`, `push-mtls.enabled=true`, `push-mtls.required=true`, `require-peer-identity-binding=true`, `allow-private-endpoints=false`, `require-hardware-backed=true`) | SRE / DevOps | Rendered manifests + staging startup test |
| **Live DLQ paging & bank statement reconciliation** | SRE / Treasury | Test alert delivered to PagerDuty/Opsgenie/SIEM + reconciliation SLA verified |
| **Online revocation & L3/L4 egress firewall** | Network / Security | OCSP stapling or automated CRL refresh + outbound CIDR firewall rules |
| **Repository visibility** (`PUBLIC` → `PRIVATE`) | Repo Admin | `gh repo edit Maniravi-repo/trustrail --visibility private` (or GitHub UI Settings) |
| **Independent penetration test & DR drill** | External / SRE | Signed pentest report with zero open Critical/High findings + failover drill |
| **Clean PR stack merge & branch protection** | Maintainers | PRs merged in order above, `main` protected with required CI checks & 2-reviewer approval |
