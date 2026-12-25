# TrustRail Cryptographic Design

This document describes the cryptographic primitives, domain separations, key lifecycles, and verification flows **actually implemented** in TrustRail, along with key rotation behavior and production KMS/HSM requirements.

## 1. Summary of Implemented Primitives

| Component | Algorithm / Format | Implementation | Purpose |
|---|---|---|---|
| Payment envelope hash | Domain-prefixed sorted JSON + SHA-256 (`sha256:<hex>`) | [CanonicalJson.java](file:///e:/work/trustrail/backend/src/main/java/com/trustrail/api/authorization/CanonicalJson.java) | Bind exact transaction details, supplier bank fingerprint, policy version, and mandate version into `transactionHash`. |
| Supplier bank fingerprints | Keyed HMAC-SHA-256 (stored metadata; computed upstream) | `V1`/`V7` `supplier_bank_accounts`, [SupplierRepository.java](file:///e:/work/trustrail/backend/src/main/java/com/trustrail/api/supplier/SupplierRepository.java) | Avoid storing full bank account numbers while detecting account swaps behind a stable UUID. |
| Control-plane receipts & tokens | Ed25519 (`EdDSA` JWT & URL-safe Base64 detached sig) | [DecisionSigner.java](file:///e:/work/trustrail/backend/src/main/java/com/trustrail/api/authorization/DecisionSigner.java), [DecisionSigningService.java](file:///e:/work/trustrail/backend/src/main/java/com/trustrail/api/authorization/DecisionSigningService.java) | Authenticate `ALLOW`/`DENY`/`REQUIRE_APPROVAL` receipts and short-lived (300s) transaction-bound authorization tokens. |
| Customer gateway co-signature | Ed25519 (independent customer-held root key) | [GatewaySigner.java](file:///e:/work/trustrail/gateway/customer-enforcement/src/main/java/com/trustrail/gateway/GatewaySigner.java), [DualRootEnforcer.java](file:///e:/work/trustrail/gateway/customer-enforcement/src/main/java/com/trustrail/gateway/DualRootEnforcer.java) | Dual-root enforcement so control-plane signing key compromise alone cannot exceed customer ceilings or replay tokens. |
| Agent identity assertion | Ed25519 compact JWT (`PRIVATE_KEY_JWT`, `alg=EdDSA`) | [AgentAssertionVerifier.java](file:///e:/work/trustrail/backend/src/main/java/com/trustrail/api/agent/AgentAssertionVerifier.java) | Authenticate requesting agent via `X-Agent-Assertion` against active `agent_credentials` public keys. |
| Human step-up & mandate approval | WebAuthn / FIDO2 (`userVerification=REQUIRED`) | [WebAuthnService.java](file:///e:/work/trustrail/backend/src/main/java/com/trustrail/api/webauthn/WebAuthnService.java) (Yubico WebAuthn library) | Bind human approval/rejection assertions to exact mandate payload hashes or action approval hashes. |
| WebAuthn enrollment grants | 32-byte `SecureRandom` token, stored as SHA-256 hex | [WebAuthnService.java](file:///e:/work/trustrail/backend/src/main/java/com/trustrail/api/webauthn/WebAuthnService.java), `V7` `webauthn_enrollment_grants` | Single-use (900s TTL) admin-issued authorization for passkey enrollment; plaintext token never stored. |
| Authorization token tracking | SHA-256 hex of `jti` (`decisionId`) | [AuthorizationDecisionService.java](file:///e:/work/trustrail/backend/src/main/java/com/trustrail/api/authorization/AuthorizationDecisionService.java), [ExecutionConsumeService.java](file:///e:/work/trustrail/backend/src/main/java/com/trustrail/api/authorization/ExecutionConsumeService.java) | Store only `token_id_hash` in `authorization_tokens` for one-time atomic consumption. |
| Audit event hash chain | Length-prefixed SHA-256 + monotonic `chain_seq` | [AuditChainWriter.java](file:///e:/work/trustrail/backend/src/main/java/com/trustrail/api/audit/AuditChainWriter.java), `V6` `audit_events.chain_seq` | Detect tampering, deletion, or reordering within a tenant's audit log. |
| Gateway caller auth | Constant-time byte compare (`MessageDigest.isEqual`) | [GatewayController.java](file:///e:/work/trustrail/gateway/customer-enforcement/src/main/java/com/trustrail/gateway/GatewayController.java) | Validate `X-Gateway-Auth` shared secret (fail-closed `503` when unset). |

---

## 2. Canonicalization & Domain-Separated Transaction Hashing

Implemented in [CanonicalJson.java](file:///e:/work/trustrail/backend/src/main/java/com/trustrail/api/authorization/CanonicalJson.java):

- **Domain prefix:** `TRUSTRAIL:PAYMENT:V1:`
- **Canonicalization:** `CanonicalJson.canonicalize` recursively sorts all `Map` keys using `TreeMap` (preserving `List` order) and serializes with Jackson `ObjectMapper`. Amounts are normalized via `BigDecimal.stripTrailingZeros().toPlainString()`.
- **Digest format:** `"sha256:" + sha256Hex("TRUSTRAIL:PAYMENT:V1:" + canonicalize(objectMapper, envelope))`
- **Envelope contents** (built in `AuthorizationDecisionService#boundTransactionEnvelope`):
  - Envelope metadata: `schemaVersion` (`"1"`), `tenantId`, `agentId`, `mandateId`, `mandateVersion`, `policySetId`, `policyVersion`, `integrationId`, `context` (sorted `TreeMap`).
  - `action`: `type`, `supplierId`, `bankAccountId`, `beneficiaryFingerprint`, `beneficiaryFingerprintKeyId`, `beneficiaryAccountVersion`, `invoiceReference`, `normalizedInvoiceReference`, `amount`, `currency`, `rail` (default `"BANK_TRANSFER"`), `valueDate`, `feeBearer` (default `"SHA"`), `businessReference`.
- **Invoice normalization:** `CanonicalJson.normalizeInvoiceReference` applies Unicode NFKC, strips format/control characters (`[\p{Cf}\p{Cc}]`), normalizes Unicode dash variants (`[\u2010-\u2015\u2212]`) to `-`, collapses whitespace, trims, and lowercases in `Locale.ROOT`. `hasSuspiciousInvoiceCharacters` flags any `Character.FORMAT`, `Character.CONTROL`, or non-ASCII (`> 127`) character so policy evaluation fails closed (`SUSPICIOUS_INVOICE_CHARACTERS`).

> **Note:** `CanonicalJson.canonicalize` is RFC 8785-*style* sorted JSON via Jackson, not a full JCS implementation for arbitrary IEEE-754 floating-point formatting. Financial amounts are serialized as decimal strings via `canonicalAmount` to avoid float drift.

---

## 3. Supplier Bank-Account Fingerprints

Schema (`V1` + `V7`) in `supplier_bank_accounts`:
- `account_fingerprint` (`VARCHAR(128)`): keyed HMAC-SHA-256 fingerprint supplied by a trusted upstream onboarding service. TrustRail never receives or stores full account numbers, and omits `account_fingerprint` from API responses.
- `fingerprint_key_id` (`VARCHAR(100)`, default `'hmac-v1'`)
- `fingerprint_algorithm` (`VARCHAR(40)`, default `'HMAC-SHA-256'`)
- `account_version` (`INTEGER`, default `1`, `CHECK > 0`)

Binding and revalidation:
- `beneficiaryFingerprint`, `beneficiaryFingerprintKeyId`, and `beneficiaryAccountVersion` are embedded in the `TRUSTRAIL:PAYMENT:V1:` envelope hash and persisted in `authorization_requests.action_payload`.
- Both `ApprovalService#revalidateAuthorization` and `ExecutionConsumeService#revalidateBeforeConsume` fail closed (`409 Conflict`) if any of those fields or `mandate.version` differ from the live database row at approval or consumption time.

> **Limitation:** The backend API does not hold the HMAC secret or compute/verify the HMAC itself; it relies on the upstream onboarding service to produce consistent keyed HMAC-SHA-256 digests and increment `fingerprint_key_id`/`account_version` on key rotation or account changes.

---

## 4. Control-Plane Ed25519 Signing (`DecisionSigner` / `DecisionSigningService`)

- **Interface:** [DecisionSigner.java](file:///e:/work/trustrail/backend/src/main/java/com/trustrail/api/authorization/DecisionSigner.java) (`keyId()`, `publicKeyX509Base64()`, `sign(byte[])`, `verify(byte[], String)`).
- **Current implementation:** [DecisionSigningService.java](file:///e:/work/trustrail/backend/src/main/java/com/trustrail/api/authorization/DecisionSigningService.java)
  - When `trustrail.authorization.signing-key-pkcs8-base64` (`TRUSTRAIL_AUTHORIZATION_SIGNING_KEY_PKCS8_BASE64`) is blank, generates an ephemeral in-memory Ed25519 key pair with key ID `local-ephemeral-<uuid>` and logs a warning.
  - When configured, requires both PKCS#8 private key, matching X.509 `SubjectPublicKeyInfo` public key, and non-blank `keyId`. Runs a startup sign-and-verify probe to reject mismatched key pairs.
- **Startup registration:** [SigningKeyRegistrar.java](file:///e:/work/trustrail/backend/src/main/java/com/trustrail/api/authorization/SigningKeyRegistrar.java) registers the active public key in `decision_signing_keys` (`V5`).
- **Signed artifacts:**
  - **Decision receipts:** `TreeMap`-sorted JSON payload signed with Ed25519, Base64URL-encoded without padding. Verified by [ReceiptService.java](file:///e:/work/trustrail/backend/src/main/java/com/trustrail/api/authorization/ReceiptService.java) using the retained public key matching `keyId`.
  - **Authorization tokens:** Compact EdDSA JWT (`{"alg":"EdDSA","typ":"JWT","kid":"<keyId>"}`) carrying `iss`, `aud` (`integrationId`), `tenant_id`, `decision_id`, `transaction_hash`, `mandate_id`, `iat`, `exp` (`iat + 300s`), `jti` (`decisionId`), `tenant_epoch`, and `mandate_epoch`. Verified cryptographically in `ExecutionConsumeService#verifySignedToken` against retained public keys in `decision_signing_keys`.

---

## 5. Dual-Root Co-Signature (`GatewaySigner` / `DualRootEnforcer`)

The customer-side enforcement gateway ([gateway/customer-enforcement](file:///e:/work/trustrail/gateway/customer-enforcement)) holds an independent Ed25519 root key so a compromise of TrustRail Cloud's signing key alone cannot authorize payouts past customer-enforced bounds.

1. **Cloud root verification:** `DualRootEnforcer#verifyCloudToken` requires header `alg=EdDSA` and `typ=JWT`, verifying the signature against the pinned `trustrail.gateway.cloud-public-key-x509-base64`. Missing key fails closed (`503`).
2. **Independent policy checks:** Verifies `iss`, `aud == gatewayId`, `transaction_hash` equality, `iat`/`exp` bounds (`exp - iat <= maxTokenTtlSeconds`, default `300`, `iat <= now + 5`), `currency == ceilingCurrency`, `amount <= maxSinglePayment`, rolling 24h `dailyCeiling`, `tenant_epoch >= localFloor`, and `mandate_epoch >= localFloor`.
3. **Local co-signature:** [GatewaySigner.java](file:///e:/work/trustrail/gateway/customer-enforcement/src/main/java/com/trustrail/gateway/GatewaySigner.java) signs:
   ```text
   TRUSTRAIL:CEA:V1:<jti>:<transactionHash>:<amountPlain>:<currency>
   ```
   using the customer's Ed25519 private key (or an ephemeral `gateway-ephemeral-<uuid>` key if unset locally). The resulting `localCoSignature` and `localKeyId` are persisted atomically with the one-time `jti` reservation via [ExecutionLedger.java](file:///e:/work/trustrail/gateway/customer-enforcement/src/main/java/com/trustrail/gateway/ExecutionLedger.java): [DurableExecutionLedger.java](file:///e:/work/trustrail/gateway/customer-enforcement/src/main/java/com/trustrail/gateway/DurableExecutionLedger.java) (`ledger-mode=file`, temp file + `FileChannel.force(true)` + `ATOMIC_MOVE`) for single-node local mode, or [JdbcExecutionLedger.java](file:///e:/work/trustrail/gateway/customer-enforcement/src/main/java/com/trustrail/gateway/JdbcExecutionLedger.java) (`ledger-mode=postgres`, `SELECT ... FOR UPDATE` on `gateway_ceiling_locks(tenant_id, currency)`) for multi-node HA.

---

## 6. Agent Assertions (`X-Agent-Assertion`, `PRIVATE_KEY_JWT`)

Verified by [AgentAssertionVerifier.java](file:///e:/work/trustrail/backend/src/main/java/com/trustrail/api/agent/AgentAssertionVerifier.java):
- Compact 3-part JWT with header `alg=EdDSA` and non-blank `kid`.
- Looks up active, unexpired credential in `agent_credentials` matching `(tenantId, agentId, keyId)`.
- Verifies Ed25519 signature over ASCII `<header>.<payload>` using stored X.509 public key (`public_key_reference`). Private keys are never stored.
- Enforces `iss == sub == agentId`, `aud == OIDC_AUDIENCE` (default `trustrail-api`), integral `iat`/`exp`, `exp > now`, `exp - iat <= 300`, and `iat <= now + 30`.
- Rotation via `POST /api/v1/agents/{agentId}/credentials/rotate` marks prior active key(s) `ROTATED`, immediately rejecting assertions signed with the old key.

> **Limitation:** `AgentAssertionVerifier` does not maintain a `jti` replay cache for `X-Agent-Assertion`. Replay protection for the decision request relies on the 300s lifetime cap and `authorization_idempotency`.

---

## 7. WebAuthn & Enrollment Grants

Implemented in [WebAuthnService.java](file:///e:/work/trustrail/backend/src/main/java/com/trustrail/api/webauthn/WebAuthnService.java):
- **Registration & assertion verification:** Uses Yubico's WebAuthn Relying Party server configured with `rpId`, `rpName`, and `allowedOrigins`. Always sets `UserVerificationRequirement.REQUIRED` and verifies `result.isUserVerified()`.
- **Challenge binding (`V2`, `V4`):** Challenges expire after 5 minutes, are single-use (`FOR UPDATE` + `consumed_at`), and bind:
  - `MANDATE_APPROVAL`: `resource_id = mandateId`, `payload_hash = sha256(4-byte-len || signedPayloadJson)`.
  - `ACTION_APPROVAL`: `payload_hash = sha256Hex(approvalId + ":" + transactionHash + ":" + decision)` where `decision` is `APPROVE` or `REJECT` (prevents reusing an `APPROVE` challenge for `REJECT`).
- **Enrollment grants (`V7`):** `POST /api/v1/auth/webauthn/enrollment-grants` (`ADMIN`-only, `issued_by <> user_id` enforced in both service and DB `CHECK`) generates 32 bytes from `SecureRandom`, Base64URL-encodes without padding, returns the token **once**, and persists only `grant_token_hash = sha256Hex(token)` with a 900-second expiry and `consumed_at` single-use guard.
- **Mandate approval artifact:** Verified WebAuthn assertions are stored as a JSON envelope (`challengeId` + `assertion`) in `mandates.signature` with the credential ID in `mandates.signing_key_id` (not re-signed by the control-plane Ed25519 key).

---

## 8. Monotonic Hash-Chained Audit Log

Implemented in [AuditChainWriter.java](file:///e:/work/trustrail/backend/src/main/java/com/trustrail/api/audit/AuditChainWriter.java) with migration `V6`:
- **Per-tenant serialization:** Acquires PostgreSQL transaction-scoped advisory lock `pg_advisory_xact_lock(hashtext(tenantId), hashtext('trustrail-audit-chain'))` before reading the chain tip.
- **Ordering:** `audit_events.chain_seq` (`BIGSERIAL`) with unique index `uq_audit_events_tenant_seq (tenant_id, chain_seq DESC)`. The tip lookup queries `ORDER BY chain_seq DESC LIMIT 1`.
- **Hash calculation:** Length-prefixed SHA-256 (big-endian 4-byte byte length followed by UTF-8 bytes) over the ordered tuple:
  `(tenantId, actorType, actorId, eventType, resourceType, resourceId, payloadJson, previousHashOrEmpty, occurredAtTruncatedToMicros)`.
- Length-prefixing prevents concatenation ambiguity between adjacent string fields.
- **Note:** `payloadJson` uses `new LinkedHashMap<>(eventPayload)` rather than recursive `CanonicalJson.canonicalize`; verifiers must hash the stored serialized JSON string representation.

---

## 9. Key Rotation Behavior

| Key Type | Rotation Mechanism | In-Flight / Historical Behavior |
|---|---|---|
| Control-plane Ed25519 (`decision_signing_keys`) | Deploy new PKCS#8 private / X.509 public key pair and new `signing-key-id`; `SigningKeyRegistrar` inserts new row. | Prior public keys remain in `decision_signing_keys` for receipt verification and unexpired token consumption. Idempotent replays of `ALLOW` decisions omit `authorizationToken` (`null`) when the stored receipt's `keyId` differs from the active signing key (no silent re-signing). Note: `SigningKeyRegistrar` does not automatically populate `retired_at` on old rows; operators should mark retired keys explicitly during rotation. |
| Agent Ed25519 (`agent_credentials`) | `POST /api/v1/agents/{agentId}/credentials/rotate` marks prior key `ROTATED` and inserts new `ACTIVE` key. | Immediate cutover: assertions signed with rotated keys fail with `401 Unauthorized`. |
| Supplier HMAC fingerprint key | Caller supplies updated `account_fingerprint` with incremented `fingerprint_key_id` and `account_version`. | In-flight decisions/tokens referencing the old key ID or version fail closed (`409 Conflict`) at approval/consume. |
| Gateway local Ed25519 root | Replace `GATEWAY_LOCAL_SIGNING_KEY_*` env vars and key ID. | Existing ledger entries keep their recorded `localKeyId` and `localCoSignature`. Downstream auditors must retain old gateway public keys. |
| Gateway pinned cloud public key | Update `GATEWAY_CLOUD_PUBLIC_KEY_X509_BASE64`. | Single pinned key currently supported (no multi-key JWKS overlap window yet in `DualRootEnforcer`). |

---

## 10. Production KMS / HSM Requirements (Pending)

Before production deployment with real funds, the following cryptographic controls are required (currently **not implemented**):
1. **KMS/HSM-backed `DecisionSigner`:** Replace in-memory PKCS#8 loading in [DecisionSigningService.java](file:///e:/work/trustrail/backend/src/main/java/com/trustrail/api/authorization/DecisionSigner.java) with an HSM/KMS adapter (AWS KMS, GCP Cloud KMS, Azure Managed HSM, or PKCS#11) where Ed25519 private keys are non-exportable.
2. **Customer-managed HSM for `GatewaySigner`:** Store the customer co-signing root inside customer-controlled HSM/KMS with dual-custody rotation and no ephemeral fallback in `PROD`.
3. **Multi-key rotation window on gateway:** Support a pinned key set (`kid -> publicKey`) in `DualRootEnforcer` for zero-downtime cloud key rotation and immediate revocation of compromised keys.
4. **Managed HMAC key & verification:** Compute/verify `supplier_bank_accounts` HMAC-SHA-256 fingerprints in a KMS-backed onboarding service with dual-key rotation support.
5. **External immutable audit anchoring:** Periodically sign and ship `(tenant_id, chain_seq, event_hash)` checkpoints to an external WORM store (e.g., S3 Object Lock Compliance Mode / transparency log) outside the primary database blast radius.
6. **Transport & database security:** Enforce TLS 1.3 (and mTLS between integration/gateway/control plane where applicable), encrypt PostgreSQL storage/backups, and run application traffic under a dedicated non-owner, non-superuser role with `UPDATE`/`DELETE` revoked on `audit_events`.
