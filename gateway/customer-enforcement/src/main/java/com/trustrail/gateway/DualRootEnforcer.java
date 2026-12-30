package com.trustrail.gateway;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

/**
 * Dual-root enforcement coordinator.
 * - Recomputes canonical TRUSTRAIL:PAYMENT:V1: hash from paymentEnvelope
 * - Pins issuer, tenant, key ID, and gateway audience
 * - Requires fresh cloud revocation heartbeat when maxRevocationStalenessSeconds > 0
 * - Enforces atomic hierarchical daily spending ceilings (GLOBAL -> ENTITY -> TENANT)
 * - Consumes the authorization on TrustRail Cloud before calling FinanceConnector
 * - Passes the customer-owned Ed25519 co-signature to FinanceConnector for verification
 * - Persists execution outcomes AND confirmation outbox records in the SAME DB transaction
 * - Rejects cross-tenant, wrong-gateway, or backwards revocation updates loudly
 */
@Service
public class DualRootEnforcer {

    private final GatewaySigningProvider localSigner;
    private final ExecutionLedger ledger;
    private final FinanceConnector connector;
    private final CloudControlPlaneClient cloudClient;
    private final ConfirmationOutbox outbox;
    private final OutboxWorker outboxWorker;
    private final ObjectMapper objectMapper;
    private final String gatewayId;
    private final String expectedIssuer;
    private final String expectedTenantId;
    private final String expectedCloudKeyId;
    private final String cloudPublicKeyX509Base64;
    private final Map<String, String> pinnedCloudKeys;
    private final java.util.Set<String> allowedSupplierIds;
    private final java.util.Set<String> allowedBeneficiaryFingerprints;
    private final BigDecimal maxSinglePayment;
    private final GatewayModels.SpendingCeilingPolicy ceilingPolicy;
    private final String ceilingCurrency;
    private final long maxTokenTtlSeconds;
    private final long maxRevocationStalenessSeconds;
    private final boolean requireCloudSync;
    private final AtomicReference<Instant> lastRevocationSyncAt = new AtomicReference<>(Instant.EPOCH);

    public DualRootEnforcer(
            GatewaySigningProvider localSigner,
            ExecutionLedger ledger,
            FinanceConnector connector,
            CloudControlPlaneClient cloudClient,
            ConfirmationOutbox outbox,
            OutboxWorker outboxWorker,
            ObjectMapper objectMapper,
            String gatewayId,
            String expectedIssuer,
            String expectedTenantId,
            String expectedCloudKeyId,
            String cloudPublicKeyX509Base64,
            BigDecimal maxSinglePayment,
            BigDecimal dailyCeiling,
            BigDecimal entityDailyCeiling,
            BigDecimal tenantDailyCeiling,
            String ceilingCurrency,
            long maxTokenTtlSeconds,
            long maxRevocationStalenessSeconds,
            boolean requireCloudSync) {
        this(localSigner, ledger, connector, cloudClient, outbox, outboxWorker, objectMapper,
                gatewayId, expectedIssuer, expectedTenantId, expectedCloudKeyId, cloudPublicKeyX509Base64,
                "", "", "", maxSinglePayment, dailyCeiling, entityDailyCeiling, tenantDailyCeiling,
                ceilingCurrency, maxTokenTtlSeconds, maxRevocationStalenessSeconds, requireCloudSync);
    }

    @Autowired
    public DualRootEnforcer(
            GatewaySigningProvider localSigner,
            ExecutionLedger ledger,
            FinanceConnector connector,
            CloudControlPlaneClient cloudClient,
            ConfirmationOutbox outbox,
            OutboxWorker outboxWorker,
            ObjectMapper objectMapper,
            @Value("${trustrail.gateway.id:trustrail-local-integration}") String gatewayId,
            @Value("${trustrail.gateway.expected-issuer:}") String expectedIssuer,
            @Value("${trustrail.gateway.expected-tenant-id:}") String expectedTenantId,
            @Value("${trustrail.gateway.expected-cloud-key-id:}") String expectedCloudKeyId,
            @Value("${trustrail.gateway.cloud-public-key-x509-base64:}") String cloudPublicKeyX509Base64,
            @Value("${trustrail.gateway.cloud-public-keys-json:}") String cloudPublicKeysJson,
            @Value("${trustrail.gateway.allowed-supplier-ids:}") String allowedSupplierIdsCsv,
            @Value("${trustrail.gateway.allowed-beneficiary-fingerprints:}") String allowedBeneficiaryFingerprintsCsv,
            @Value("${trustrail.gateway.max-single-payment:5000.00}") BigDecimal maxSinglePayment,
            @Value("${trustrail.gateway.daily-ceiling:25000.00}") BigDecimal dailyCeiling,
            @Value("${trustrail.gateway.entity-daily-ceiling:25000.00}") BigDecimal entityDailyCeiling,
            @Value("${trustrail.gateway.tenant-daily-ceiling:25000.00}") BigDecimal tenantDailyCeiling,
            @Value("${trustrail.gateway.ceiling-currency:USD}") String ceilingCurrency,
            @Value("${trustrail.gateway.max-token-ttl-seconds:300}") long maxTokenTtlSeconds,
            @Value("${trustrail.gateway.max-revocation-staleness-seconds:30}") long maxRevocationStalenessSeconds,
            @Value("${trustrail.gateway.require-cloud-sync:true}") boolean requireCloudSync) {
        this.localSigner = localSigner;
        this.ledger = ledger;
        this.connector = connector;
        this.cloudClient = cloudClient;
        this.outbox = outbox;
        this.outboxWorker = outboxWorker;
        this.objectMapper = objectMapper;
        this.gatewayId = gatewayId;
        this.expectedIssuer = expectedIssuer;
        this.expectedTenantId = expectedTenantId;
        this.expectedCloudKeyId = expectedCloudKeyId;
        this.cloudPublicKeyX509Base64 = cloudPublicKeyX509Base64;
        this.pinnedCloudKeys = buildPinnedCloudKeys(objectMapper, cloudPublicKeysJson, expectedCloudKeyId, cloudPublicKeyX509Base64);
        this.allowedSupplierIds = parseCsvSet(allowedSupplierIdsCsv);
        this.allowedBeneficiaryFingerprints = parseCsvSet(allowedBeneficiaryFingerprintsCsv);
        this.maxSinglePayment = maxSinglePayment;
        this.ceilingPolicy = new GatewayModels.SpendingCeilingPolicy(
                dailyCeiling, entityDailyCeiling, tenantDailyCeiling);
        this.ceilingCurrency = ceilingCurrency;
        this.maxTokenTtlSeconds = maxTokenTtlSeconds;
        this.maxRevocationStalenessSeconds = maxRevocationStalenessSeconds;
        this.requireCloudSync = requireCloudSync;
    }

    private static Map<String, String> buildPinnedCloudKeys(
            ObjectMapper objectMapper, String keysJson, String singleKid, String singleKey) {
        Map<String, String> keys = new java.util.LinkedHashMap<>();
        if (keysJson != null && !keysJson.isBlank()) {
            try {
                JsonNode node = objectMapper.readTree(keysJson);
                if (!node.isObject()) {
                    throw new IllegalArgumentException("cloud-public-keys-json must be a JSON object mapping kid -> x509Base64");
                }
                node.fields().forEachRemaining(entry -> {
                    String kid = entry.getKey() == null ? "" : entry.getKey().trim();
                    String pub = entry.getValue().isTextual() ? entry.getValue().asText().trim() : "";
                    if (kid.isBlank() || pub.isBlank()) {
                        throw new IllegalArgumentException("cloud-public-keys-json contains blank kid or public key");
                    }
                    keys.put(kid, pub);
                });
            } catch (IllegalArgumentException exception) {
                throw exception;
            } catch (Exception exception) {
                throw new IllegalArgumentException("Invalid cloud-public-keys-json: " + exception.getMessage(), exception);
            }
        }
        if (singleKey != null && !singleKey.isBlank() && singleKid != null && !singleKid.isBlank()) {
            String trimmedKid = singleKid.trim();
            String trimmedPub = singleKey.trim();
            String existing = keys.get(trimmedKid);
            if (existing != null && !existing.equals(trimmedPub)) {
                throw new IllegalArgumentException(
                        "Conflicting cloud public key configured for kid=" + trimmedKid);
            }
            keys.put(trimmedKid, trimmedPub);
        }
        return Map.copyOf(keys);
    }

    private static java.util.Set<String> parseCsvSet(String csv) {
        if (csv == null || csv.isBlank()) {
            return java.util.Set.of();
        }
        java.util.Set<String> set = new java.util.LinkedHashSet<>();
        for (String item : csv.split(",")) {
            String trimmed = item.trim();
            if (!trimmed.isEmpty()) {
                set.add(trimmed);
            }
        }
        return java.util.Set.copyOf(set);
    }

    private boolean hasCloudKeysConfigured() {
        return !pinnedCloudKeys.isEmpty()
                || (cloudPublicKeyX509Base64 != null && !cloudPublicKeyX509Base64.isBlank());
    }

    private String resolvePinnedCloudKey(String kid, String context) {
        if (kid == null || kid.isBlank()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, context + " missing kid");
        }
        String trimmedKid = kid.trim();
        if (!pinnedCloudKeys.isEmpty()) {
            String mapped = pinnedCloudKeys.get(trimmedKid);
            if (mapped == null) {
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED,
                        context + " signing key ID (kid) is not pinned on this gateway");
            }
            return mapped;
        }
        if (expectedCloudKeyId != null && !expectedCloudKeyId.isBlank()
                && !expectedCloudKeyId.equals(trimmedKid)) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED,
                    context + " signing key ID (kid) is not pinned on this gateway");
        }
        if (cloudPublicKeyX509Base64 == null || cloudPublicKeyX509Base64.isBlank()) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,
                    "Gateway cloud public key is not configured (failing closed)");
        }
        return cloudPublicKeyX509Base64;
    }

    public GatewayModels.LedgerEntry verifyAndExecute(GatewayModels.ExecutePaymentRequest request) {
        if (!hasCloudKeysConfigured()) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,
                    "Gateway cloud public key is not configured (failing closed)");
        }
        if (expectedIssuer == null || expectedIssuer.isBlank()
                || expectedTenantId == null || expectedTenantId.isBlank()) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,
                    "Gateway expected issuer and tenant ID must be pinned (failing closed)");
        }
        if (maxRevocationStalenessSeconds > 0) {
            Instant lastSync = lastRevocationSyncAt.get();
            if (lastSync == null || lastSync.plusSeconds(maxRevocationStalenessSeconds).isBefore(Instant.now())) {
                throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,
                        "Revocation state is stale; failing closed until cloud heartbeat refreshes");
            }
        }
        if (request == null || request.authorizationToken() == null || request.authorizationToken().isBlank()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Missing TrustRail authorization token");
        }
        if (request.paymentEnvelope() == null || request.paymentEnvelope().isEmpty()) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,
                    "Full canonical paymentEnvelope is required");
        }

        // 1. Validate canonical envelope structure and extract trusted payment fields ONLY from it.
        Map<String, Object> envelope = request.paymentEnvelope();
        if (!"1".equals(String.valueOf(envelope.get("schemaVersion")))) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,
                    "Unsupported paymentEnvelope schemaVersion");
        }
        String envTenantId = requireEnvelopeText(envelope, "tenantId");
        String envEntityId = envelope.get("entityId") == null || String.valueOf(envelope.get("entityId")).isBlank()
                ? "default" : String.valueOf(envelope.get("entityId"));
        String envAgentId = requireEnvelopeText(envelope, "agentId");
        String envMandateId = requireEnvelopeText(envelope, "mandateId");
        String envIntegrationId = requireEnvelopeText(envelope, "integrationId");
        int envPolicyVersion = requireEnvelopeInt(envelope, "policyVersion");

        Object rawAction = envelope.get("action");
        if (!(rawAction instanceof Map<?, ?> actionMap)) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,
                    "paymentEnvelope.action object is required");
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> action = (Map<String, Object>) actionMap;
        String envCurrency = requireEnvelopeText(action, "currency");
        String envBeneficiaryFingerprint = requireEnvelopeText(action, "beneficiaryFingerprint");
        BigDecimal envAmount = parsePositiveAmount(requireEnvelopeText(action, "amount"));
        String envSupplierId = requireEnvelopeText(action, "supplierId");
        String envBankAccountId = requireEnvelopeText(action, "bankAccountId");
        int envBeneficiaryAccountVersion = requireEnvelopeInt(action, "beneficiaryAccountVersion");
        if (envBeneficiaryAccountVersion <= 0) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,
                    "paymentEnvelope.action.beneficiaryAccountVersion must be positive");
        }
        requireEnvelopeText(action, "invoiceReference");
        requireEnvelopeText(action, "normalizedInvoiceReference");

        if (!ceilingCurrency.equals(envCurrency)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                    "Payment currency does not match customer-enforced ceiling currency");
        }
        if (envAmount.compareTo(maxSinglePayment) > 0) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                    "Amount exceeds customer-enforced single payment ceiling");
        }
        if (!expectedTenantId.equals(envTenantId)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                    "Envelope tenantId does not match pinned gateway tenant");
        }
        if (!gatewayId.equals(envIntegrationId)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                    "Envelope integrationId does not match this gateway");
        }
        // F-02 defense-in-depth: enforce optional customer-local supplier/beneficiary allowlists
        // so even a compromised cloud signing key cannot route funds to an unapproved account.
        if (!allowedSupplierIds.isEmpty() && !allowedSupplierIds.contains(envSupplierId)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                    "Supplier is not in customer-local gateway allowlist");
        }
        if (!allowedBeneficiaryFingerprints.isEmpty()
                && !allowedBeneficiaryFingerprints.contains(envBeneficiaryFingerprint)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                    "Beneficiary fingerprint is not in customer-local gateway allowlist");
        }

        // 2. Verify cloud JWT header (alg, typ, kid) and Ed25519 signature against pinned key ring (F-21).
        VerifiedToken verified = verifyCloudToken(request.authorizationToken());
        JsonNode claims = verified.claims();

        // 3. Verify all pinned identity, scope, and policy claims.
        String issuer = requireNonBlankClaim(claims, "iss");
        String audience = requireNonBlankClaim(claims, "aud");
        String tenantId = requireNonBlankClaim(claims, "tenant_id");
        String decisionId = requireNonBlankClaim(claims, "decision_id");
        String agentId = requireNonBlankClaim(claims, "agent_id");
        String mandateId = requireNonBlankClaim(claims, "mandate_id");
        String tokenTxHash = requireNonBlankClaim(claims, "transaction_hash");
        String jti = requireNonBlankClaim(claims, "jti");
        if (!claims.path("policy_version").isIntegralNumber()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Token missing integral policy_version");
        }
        int tokenPolicyVersion = claims.path("policy_version").asInt();

        if (!expectedIssuer.equals(issuer)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Token issuer does not match pinned issuer");
        }
        if (!gatewayId.equals(audience)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Token audience does not match this gateway");
        }
        if (!expectedTenantId.equals(tenantId) || !envTenantId.equals(tenantId)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Token tenant_id does not match pinned tenant");
        }
        if (!envAgentId.equals(agentId)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Token agent_id does not match envelope");
        }
        if (!envMandateId.equals(mandateId)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Token mandate_id does not match envelope");
        }
        if (!decisionId.equals(jti)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Token decision_id does not match jti");
        }
        if (envPolicyVersion != tokenPolicyVersion) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Token policy_version does not match envelope");
        }

        // 4. Recompute canonical hash directly from paymentEnvelope.
        String computedHash = CanonicalJson.hashPaymentEnvelope(objectMapper, envelope);
        if (!computedHash.equals(tokenTxHash)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "Recomputed transaction hash does not match signed cloud token");
        }
        if (request.transactionHash() != null && !request.transactionHash().isBlank()
                && !computedHash.equals(request.transactionHash())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "Caller transactionHash does not match recomputed envelope hash");
        }

        // 5. Verify bounded token lifetime and revocation epoch floors.
        if (!claims.path("iat").isIntegralNumber() || !claims.path("exp").isIntegralNumber()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Token missing integral iat/exp");
        }
        long nowEpoch = Instant.now().getEpochSecond();
        long iat = claims.path("iat").asLong();
        long exp = claims.path("exp").asLong();
        if (exp <= nowEpoch || iat <= 0 || iat > nowEpoch + 5 || exp <= iat || exp - iat > maxTokenTtlSeconds) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "Authorization token expired, future-dated, or TTL exceeded");
        }

        if (!claims.path("tenant_epoch").isIntegralNumber() || !claims.path("mandate_epoch").isIntegralNumber()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED,
                    "Token missing required revocation epoch claims");
        }
        long tokenTenantEpoch = claims.path("tenant_epoch").asLong();
        long tokenMandateEpoch = claims.path("mandate_epoch").asLong();
        if (tokenTenantEpoch <= 0 || tokenMandateEpoch <= 0) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Revocation epochs must be positive");
        }
        if (tokenTenantEpoch < ledger.tenantEpochFloor(expectedTenantId)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Stale tenant revocation epoch");
        }
        if (tokenMandateEpoch < ledger.mandateEpochFloor(mandateId)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Stale mandate revocation epoch");
        }

        // 5b. Fail-closed control-plane-synced beneficiary lifecycle enforcement (BEFORE consume & connector).
        GatewayModels.BeneficiaryState benState = ledger.findBeneficiaryState(expectedTenantId, envBankAccountId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.CONFLICT,
                        "Beneficiary bank account state is missing on gateway; failing closed"));
        if (!"ACTIVE".equals(benState.status())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "Beneficiary bank account is not ACTIVE (status=" + benState.status() + "); payment blocked");
        }
        if (!benState.supplierId().equals(envSupplierId)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "Beneficiary bank account supplierId mismatch; payment blocked");
        }
        if (!benState.bankAccountId().equals(envBankAccountId)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "Beneficiary bankAccountId mismatch; payment blocked");
        }
        if (!benState.accountFingerprint().equals(envBeneficiaryFingerprint)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "Beneficiary bank-account fingerprint changed after authorization; payment blocked");
        }
        if (benState.accountVersion() != envBeneficiaryAccountVersion) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "Beneficiary bank-account version mismatch (gateway=" + benState.accountVersion()
                            + ", envelope=" + envBeneficiaryAccountVersion + "); payment blocked");
        }
        if (benState.activatesAtEpochSeconds() > nowEpoch) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "Beneficiary bank account is still in cooling-off until epoch="
                            + benState.activatesAtEpochSeconds() + "; payment blocked");
        }

        // 6. Produce customer-owned co-signature over exact verified envelope fields.
        String coSignInput = "TRUSTRAIL:CEA:V1:" + jti + ":" + computedHash + ":"
                + CanonicalJson.canonicalAmount(envAmount) + ":" + envCurrency + ":" + envBeneficiaryFingerprint;
        String localCoSignature = localSigner.sign(coSignInput.getBytes(StandardCharsets.UTF_8));

        // 7. Atomically reserve hierarchical ceilings (GLOBAL -> ENTITY -> TENANT) and jti.
        Instant now = Instant.now();
        String idempotencyRef = "TR-" + jti;
        GatewayModels.LedgerEntry reservation = new GatewayModels.LedgerEntry(
                jti, expectedTenantId, envEntityId, mandateId, computedHash, envAmount, envCurrency,
                idempotencyRef, "EXECUTING", localCoSignature, localSigner.keyId(), now, now);

        boolean reserved;
        try {
            reserved = ledger.tryReserve(reservation, ceilingPolicy, now);
        } catch (IllegalStateException ceilingExceeded) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, ceilingExceeded.getMessage());
        }
        if (!reserved) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Authorization receipt jti already consumed");
        }

        // 8. Consume authorization in TrustRail Cloud BEFORE calling the finance connector.
        if (requireCloudSync) {
            try {
                cloudClient.consume(request.authorizationToken(), computedHash, gatewayId, "gw-con-" + jti);
            } catch (ResponseStatusException cloudErr) {
                ledger.updateOutcome(jti, "FAILED", idempotencyRef);
                throw cloudErr;
            }
        }

        // 9. Execute with customer co-signature verified by FinanceConnector;
        //    commit outcome AND confirmation outbox atomically in the same transaction.
        GatewayModels.ExecutionOutcome outcome;
        try {
            outcome = connector.executeBound(
                    jti, idempotencyRef, envAmount, envCurrency, envSupplierId, envBeneficiaryFingerprint,
                    coSignInput, localCoSignature);
        } catch (Exception exception) {
            ledger.updateOutcomeAndEnqueueConfirm(jti, decisionId, "UNKNOWN", idempotencyRef, requireCloudSync);
            if (requireCloudSync) {
                outboxWorker.runOnce();
            }
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY,
                    "Downstream connector error; payment marked UNKNOWN for reconciliation");
        }

        GatewayModels.LedgerEntry updated = ledger.updateOutcomeAndEnqueueConfirm(
                jti, decisionId, outcome.status(), outcome.executionReference(), requireCloudSync);
        if (requireCloudSync) {
            outboxWorker.runOnce();
        }
        return updated;
    }

    public int flushPendingConfirmations() {
        return outboxWorker.runOnce();
    }

    public long pendingConfirmCount() {
        return outbox.countPending();
    }

    public GatewayModels.LedgerEntry reconcile(String jti) {
        GatewayModels.LedgerEntry existing = ledger.find(jti)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Execution not found"));
        if ("SUCCEEDED".equals(existing.status()) || "FAILED".equals(existing.status())) {
            return existing;
        }
        String confirmed = connector.queryStatus(existing.executionReference());
        if ("UNKNOWN".equals(confirmed)) {
            if (!"UNKNOWN".equals(existing.status())) {
                return ledger.updateOutcomeAndEnqueueConfirm(
                        jti, jti, "UNKNOWN", existing.executionReference(), requireCloudSync);
            }
            return existing;
        }
        GatewayModels.LedgerEntry resolved = ledger.updateOutcomeAndEnqueueConfirm(
                jti, jti, confirmed, existing.executionReference(), requireCloudSync);
        if (requireCloudSync) {
            outboxWorker.runOnce();
        }
        return resolved;
    }

    public void applyRevocation(GatewayModels.RevocationUpdateRequest request) {
        if (request == null || request.tenantId() == null || request.tenantId().isBlank()) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "Revocation tenantId is required");
        }
        if (request.gatewayId() == null || request.gatewayId().isBlank()) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "Revocation gatewayId is required");
        }
        if (expectedTenantId != null && !expectedTenantId.isBlank()
                && !expectedTenantId.equals(request.tenantId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                    "Revocation tenantId does not match pinned gateway tenant");
        }
        if (!gatewayId.equals(request.gatewayId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                    "Revocation gatewayId does not match this gateway");
        }
        if (request.tenantEpoch() < 0 || request.mandateEpoch() < 0) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "Revocation epochs cannot be negative");
        }
        long currentTenantFloor = ledger.tenantEpochFloor(request.tenantId());
        if (request.tenantEpoch() > 0 && request.tenantEpoch() < currentTenantFloor) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "Stale tenant revocation epoch rejected (cannot roll back)");
        }
        if (request.mandateId() != null && !request.mandateId().isBlank() && request.mandateEpoch() > 0) {
            long currentMandateFloor = ledger.mandateEpochFloor(request.mandateId());
            if (request.mandateEpoch() < currentMandateFloor) {
                throw new ResponseStatusException(HttpStatus.CONFLICT,
                        "Stale mandate revocation epoch rejected (cannot roll back)");
            }
        }
        ledger.advanceEpochs(request.tenantId(), request.tenantEpoch(), request.mandateId(), request.mandateEpoch());
        lastRevocationSyncAt.set(Instant.now());
    }

    public static String canonicalBeneficiaryUpdateInput(
            String gatewayId, String tenantId, String supplierId, String bankAccountId,
            String accountFingerprint, int accountVersion, String status,
            long activatesAtEpochSeconds, long updatedAtEpochSeconds) {
        return "TRUSTRAIL:BENEFICIARY:V1:" + gatewayId + ":" + tenantId + ":" + supplierId + ":"
                + bankAccountId + ":" + accountFingerprint + ":" + accountVersion + ":"
                + status + ":" + activatesAtEpochSeconds + ":" + updatedAtEpochSeconds;
    }

    public GatewayModels.BeneficiaryAckResponse applyBeneficiaryUpdate(GatewayModels.BeneficiaryStatusUpdateRequest request) {
        if (!hasCloudKeysConfigured()) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,
                    "Gateway cloud public key is not configured (failing closed)");
        }
        if (request == null || isBlank(request.gatewayId()) || isBlank(request.tenantId())
                || isBlank(request.supplierId()) || isBlank(request.bankAccountId())
                || isBlank(request.accountFingerprint()) || isBlank(request.status())
                || isBlank(request.keyId()) || isBlank(request.signature())) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,
                    "Beneficiary update missing required signed fields");
        }
        if (expectedTenantId != null && !expectedTenantId.isBlank()
                && !expectedTenantId.equals(request.tenantId().trim())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                    "Beneficiary update tenantId does not match pinned gateway tenant");
        }
        if (!gatewayId.equals(request.gatewayId().trim())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                    "Beneficiary update gatewayId does not match this gateway");
        }
        if (request.accountVersion() <= 0 || request.activatesAtEpochSeconds() < 0 || request.updatedAtEpochSeconds() < 0) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,
                    "Beneficiary update accountVersion must be positive and timestamps non-negative");
        }
        String normalizedStatus = request.status().trim().toUpperCase(java.util.Locale.ROOT);
        if (!"ACTIVE".equals(normalizedStatus) && !"PENDING".equals(normalizedStatus)
                && !"REVOKED".equals(normalizedStatus)) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,
                    "Beneficiary update status must be ACTIVE, PENDING, or REVOKED");
        }
        String pinnedKey = resolvePinnedCloudKey(request.keyId(), "Beneficiary update");
        String canonical = canonicalBeneficiaryUpdateInput(
                request.gatewayId().trim(), request.tenantId().trim(), request.supplierId().trim(),
                request.bankAccountId().trim(), request.accountFingerprint().trim(),
                request.accountVersion(), normalizedStatus,
                request.activatesAtEpochSeconds(), request.updatedAtEpochSeconds());
        if (!GatewaySigner.verifyEd25519(
                pinnedKey,
                canonical.getBytes(StandardCharsets.UTF_8),
                request.signature().trim())) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED,
                    "Invalid cloud Ed25519 signature on beneficiary update");
        }
        GatewayModels.BeneficiaryState state = new GatewayModels.BeneficiaryState(
                request.supplierId().trim(), request.bankAccountId().trim(),
                request.accountFingerprint().trim(), request.accountVersion(),
                normalizedStatus, request.activatesAtEpochSeconds(), request.updatedAtEpochSeconds());
        try {
            ledger.recordBeneficiaryState(request.tenantId().trim(), state);
        } catch (IllegalStateException rollback) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, rollback.getMessage());
        }
        return new GatewayModels.BeneficiaryAckResponse(
                request.gatewayId().trim(), request.tenantId().trim(),
                state.supplierId(), state.bankAccountId(), state.accountFingerprint(),
                state.accountVersion(), state.status(), state.activatesAtEpochSeconds(), true);
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    public GatewayModels.GatewayStatusResponse status() {
        return new GatewayModels.GatewayStatusResponse(
                gatewayId,
                localSigner.keyId(),
                maxSinglePayment,
                ceilingPolicy.globalDailyCeiling(),
                ceilingPolicy.entityDailyCeiling(),
                ceilingPolicy.tenantDailyCeiling(),
                ledger.allTenantEpochs(),
                ledger.allMandateEpochs(),
                outbox.countPending(),
                outbox.countDeadLetter());
    }

    private VerifiedToken verifyCloudToken(String compactJwt) {
        try {
            String[] parts = compactJwt.split("\\.", -1);
            if (parts.length != 3 || parts[0].isBlank() || parts[1].isBlank() || parts[2].isBlank()) {
                throw new IllegalArgumentException("Malformed JWT");
            }
            JsonNode header = objectMapper.readTree(Base64.getUrlDecoder().decode(parts[0]));
            if (!"EdDSA".equals(header.path("alg").asText()) || !"JWT".equals(header.path("typ").asText())) {
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Cloud token header must be EdDSA JWT");
            }
            String kid = header.path("kid").asText("");
            String pinnedKey = resolvePinnedCloudKey(kid, "Cloud token");
            byte[] signingInput = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII);
            if (!GatewaySigner.verifyEd25519(pinnedKey, signingInput, parts[2])) {
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid cloud token signature");
            }
            JsonNode claims = objectMapper.readTree(Base64.getUrlDecoder().decode(parts[1]));
            return new VerifiedToken(kid, claims);
        } catch (ResponseStatusException exception) {
            throw exception;
        } catch (Exception exception) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Cloud token verification failed");
        }
    }

    private record VerifiedToken(String kid, JsonNode claims) { }

    private static String requireNonBlankClaim(JsonNode claims, String field) {
        JsonNode node = claims.path(field);
        if (!node.isTextual() || node.asText().isBlank()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Token missing required claim: " + field);
        }
        return node.asText();
    }

    private static String requireEnvelopeText(Map<String, Object> map, String field) {
        Object value = map.get(field);
        if (value == null || String.valueOf(value).isBlank()) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,
                    "paymentEnvelope missing required field: " + field);
        }
        return String.valueOf(value);
    }

    private static int requireEnvelopeInt(Map<String, Object> map, String field) {
        Object value = map.get(field);
        if (value instanceof Number num) {
            return num.intValue();
        }
        throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,
                "paymentEnvelope missing integer field: " + field);
    }

    private static BigDecimal parsePositiveAmount(String raw) {
        try {
            BigDecimal amount = new BigDecimal(raw);
            if (amount.compareTo(BigDecimal.ZERO) <= 0) {
                throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "Amount must be positive");
            }
            return amount;
        } catch (NumberFormatException exception) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "Invalid decimal amount in envelope");
        }
    }
}
