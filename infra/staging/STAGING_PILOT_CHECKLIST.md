# TrustRail Staging Pilot Checklist

> Use this checklist to move from automated CI (`main`) to a **controlled staging / sandbox pilot**. Do **not** enable live PSP keys (`allow-live-keys=true`) or real bank credentials until every box and external assurance item in [production-readiness-gate.md](../../docs/security/production-readiness-gate.md) is signed off.

## 1. Provision AWS KMS Ed25519 Keys (Stage 2 or Stage 3)
- [ ] Apply [infra/terraform/aws-kms/](../terraform/aws-kms/README.md) in the staging account(s).
- [ ] Confirm `decision_signer` and `gateway_cosigner` are **distinct** `ECC_NIST_EDWARDS25519` (`SIGN_VERIFY`) keys.
- [ ] Confirm `decision_signer` splits `kms:DescribeKey`/`kms:GetPublicKey` from `kms:Sign` (`kms:SigningAlgorithm = ED25519_SHA_512`).
- [ ] For Stage 3 cross-account signing, verify `create_cross_account_decision_role = true`, `sts:ExternalId` is unique (≥16 chars), and TrustRail Cloud has explicit `Deny` on `gateway_cosigner`.
- [ ] Export `decision_signer` public key (X.509 Base64) and pin it on the gateway (`GATEWAY_CLOUD_PUBLIC_KEY_X509_BASE64`).

## 2. Run Opt-In Live AWS KMS Integration Tests
- [ ] Run backend live KMS IT:
  ```bash
  TRUSTRAIL_RUN_AWS_KMS_IT=true \
  AWS_KMS_DECISION_KEY_ARN=arn:aws:kms:... \
  AWS_KMS_REGION=us-east-1 \
  AWS_KMS_ASSUME_ROLE_ARN=arn:aws:iam::...:role/trustrail-decision-signer-staging \
  AWS_KMS_EXTERNAL_ID=... \
  AWS_KMS_INVALID_KEY_ARN=arn:aws:kms:... \
  ./backend/mvnw -f backend/pom.xml -B -Dtest=AwsKmsDecisionSignerIT test
  ```
- [ ] Run gateway live KMS IT (using customer gateway workload IAM identity, no `AssumeRole`):
  ```bash
  TRUSTRAIL_RUN_AWS_KMS_IT=true \
  AWS_KMS_GATEWAY_KEY_ARN=arn:aws:kms:... \
  AWS_KMS_REGION=us-east-1 \
  AWS_KMS_INVALID_KEY_ARN=arn:aws:kms:... \
  ./backend/mvnw -f gateway/customer-enforcement/pom.xml -B -Dtest=AwsKmsGatewaySignerIT test
  ```
- [ ] Archive verbatim test logs as staging evidence.

## 3. Certificates, mTLS & Network Boundaries
- [ ] Issue separate PKCS#12 client/server certificates (`TLSv1.3`) with SAN matching `GATEWAY_ID` (`dns:<gatewayId>` or `urn:trustrail:gateway:<gatewayId>`).
- [ ] Configure automated CRL refresh / OCSP stapling and mount CRL files read-only (`0400`).
- [ ] Verify L3/L4 egress firewall rules allow only intended endpoints (cloud API, KMS, PostgreSQL, chosen PSP sandbox, alert webhook).
- [ ] Confirm `TRUSTRAIL_GATEWAY_EGRESS_ALLOWED_HOSTS` contains only approved gateway hostnames and `ALLOW_PRIVATE_ENDPOINTS=false`.
- [ ] Verify atomic hot certificate rotation (replace PKCS#12 via atomic rename) without restarting services.

## 4. Database, Secrets & Startup Guard Verification
- [ ] Copy [env.production.example](./env.production.example) to `.env.staging` (stored outside git) and populate from your secret manager.
- [ ] Verify PostgreSQL TLS (`sslmode=verify-full`) and separate credentials/databases for `trustrail-api` and `trustrail-gateway`.
- [ ] Verify `GATEWAY_AUTH_TOKEN` and `GATEWAY_REVOCATION_AUTH_TOKEN` are distinct high-entropy secrets.
- [ ] Start both services using [compose.production-template.yaml](./compose.production-template.yaml) (or equivalent Kubernetes/ECS manifests) and confirm Flyway applies backend `V1–V12` and gateway `V1–V4`.
- [ ] Negative startup test: verify startup **fails closed** when any of `beneficiary-sync.scheduler-enabled`, `outbox.scheduler-enabled`, `push-mtls.required`, `mtls.enabled`, or `require-tenant-isolated-keys` is set to `false`.

## 5. Sandbox PSP & Beneficiary Lifecycle Verification
- [ ] Keep `ALLOW_LIVE_KEYS=false` on both Stripe (`sk_test_*`) and RazorpayX (`rzp_test_*`).
- [ ] Register a test supplier, add a bank account, verify maker-checker blocks self-verification (`403`), verify with a second user, and confirm:
  - `syncStatus=SYNCED` after explicit gateway acknowledgment
  - `paymentReady=false` while cooling-off is active
  - `paymentReady=true` only after `activatesAt` expires
- [ ] Execute one sandbox payout/transfer and verify idempotency replay returns no duplicate payout.
- [ ] Change/revoke the bank account and verify a previously authorized token is rejected with `0` outbound PSP calls.
- [ ] Simulate a gateway outage during `verifyBankAccount` / `changeBankAccount`, confirm `beneficiary_sync_outbox` retries and transitions to `DEAD_LETTER` after `max-attempts`, verify alert delivery, requeue, and confirm recovery to `SYNCED`.

## 6. Operational & DR Drills (Before Considering Go-Live)
- [ ] Deliver a test HMAC-signed alert from both `DeadLetterAlertDispatcher` and `SecurityAlertWebhookDispatcher` to PagerDuty / Opsgenie / SIEM.
- [ ] Run PostgreSQL backup/restore and failover drill; verify RTO/RPO targets.
- [ ] Ingest a test read-only bank feed batch and verify `UNMATCHED` / `MISMATCHED` debit detection triggers `CRITICAL` incidents.
- [ ] Complete zero-downtime Ed25519 key-rotation drill (provision new KMS key, retain old public key, verify old receipts still validate).
- [ ] Complete independent penetration test (zero open Critical/High findings) before switching `ALLOW_LIVE_KEYS=true`.
