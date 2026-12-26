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
            String tenantId,
            String mandateId,
            long tenantEpoch,
            long mandateEpoch) { }

    public record LedgerEntry(
            String jti,
            String tenantId,
            String mandateId,
            String transactionHash,
            BigDecimal amount,
            String currency,
            String executionReference,
            String status,
            String localCoSignature,
            String localKeyId,
            Instant consumedAt,
            Instant updatedAt) { }

    public record ExecutionOutcome(
            String status,
            String executionReference,
            String detail) { }

    public record GatewayStatusResponse(
            String gatewayId,
            String localKeyId,
            BigDecimal maxSinglePayment,
            BigDecimal dailyCeiling,
            Map<String, Long> tenantEpochs,
            Map<String, Long> mandateEpochs) { }
}
