package com.trustrail.gateway;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.Map;

public record GatewayModels() {

    public record ExecutePaymentRequest(
            String authorizationToken,
            String transactionHash,
            BigDecimal amount,
            String currency,
            String beneficiaryFingerprint,
            String simulationMode) { }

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
