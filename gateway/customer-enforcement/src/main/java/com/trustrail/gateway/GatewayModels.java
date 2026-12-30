package com.trustrail.gateway;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.Map;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

public record GatewayModels() {

    /**
     * Public execution request bound strictly to the canonical payment envelope.
     * Unknown properties (including any caller-supplied simulationMode) are rejected.
     */
    @JsonIgnoreProperties(ignoreUnknown = false)
    public record ExecutePaymentRequest(
            String authorizationToken,
            String transactionHash,
            Map<String, Object> paymentEnvelope) { }

    @JsonIgnoreProperties(ignoreUnknown = false)
    public record RevocationUpdateRequest(
            String gatewayId,
            String tenantId,
            String mandateId,
            long tenantEpoch,
            long mandateEpoch) {
        public RevocationUpdateRequest(String tenantId, String mandateId, long tenantEpoch, long mandateEpoch) {
            this(null, tenantId, mandateId, tenantEpoch, mandateEpoch);
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = false)
    public record BeneficiaryStatusUpdateRequest(
            String gatewayId,
            String tenantId,
            String supplierId,
            String bankAccountId,
            String accountFingerprint,
            int accountVersion,
            String status,
            long activatesAtEpochSeconds,
            long updatedAtEpochSeconds,
            String keyId,
            String signature) { }

    public record BeneficiaryState(
            String supplierId,
            String bankAccountId,
            String accountFingerprint,
            int accountVersion,
            String status,
            long activatesAtEpochSeconds,
            long updatedAtEpochSeconds) { }

    public record BeneficiaryAckResponse(
            String gatewayId,
            String tenantId,
            String supplierId,
            String bankAccountId,
            String accountFingerprint,
            int accountVersion,
            String status,
            long activatesAtEpochSeconds,
            boolean acknowledged) { }

    /**
     * Explicit hierarchical daily spending ceiling policy across three scopes:
     * GLOBAL (entire gateway), ENTITY (legal entity / BU), and TENANT.
     */
    public record SpendingCeilingPolicy(
            BigDecimal globalDailyCeiling,
            BigDecimal entityDailyCeiling,
            BigDecimal tenantDailyCeiling) {
        public SpendingCeilingPolicy(BigDecimal globalDailyCeiling) {
            this(globalDailyCeiling, globalDailyCeiling, globalDailyCeiling);
        }
    }

    public record LedgerEntry(
            String jti,
            String tenantId,
            String entityId,
            String mandateId,
            String transactionHash,
            BigDecimal amount,
            String currency,
            String executionReference,
            String status,
            String localCoSignature,
            String localKeyId,
            Instant consumedAt,
            Instant updatedAt) {
        public LedgerEntry(
                String jti, String tenantId, String mandateId, String transactionHash,
                BigDecimal amount, String currency, String executionReference, String status,
                String localCoSignature, String localKeyId, Instant consumedAt, Instant updatedAt) {
            this(jti, tenantId, "default", mandateId, transactionHash, amount, currency,
                    executionReference, status, localCoSignature, localKeyId, consumedAt, updatedAt);
        }
    }

    public record ExecutionOutcome(
            String status,
            String executionReference,
            String detail) { }

    public record OutboxRecord(
            String jti,
            String decisionId,
            String executionReference,
            String executionStatus,
            String idempotencyKey,
            String status,
            int attempts,
            int maxAttempts,
            Instant nextAttemptAt,
            String lastError) { }

    @JsonIgnoreProperties(ignoreUnknown = false)
    public record RequeueDeadLetterRequest(
            String operatorId,
            String reason) { }

    public record GatewayStatusResponse(
            String gatewayId,
            String localKeyId,
            BigDecimal maxSinglePayment,
            BigDecimal dailyCeiling,
            BigDecimal entityDailyCeiling,
            BigDecimal tenantDailyCeiling,
            Map<String, Long> tenantEpochs,
            Map<String, Long> mandateEpochs,
            long pendingOutboxCount,
            long deadLetterOutboxCount) { }
}
