package com.trustrail.api.mandate;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record MandateRecord(
        UUID id,
        UUID tenantId,
        String mandateKey,
        int version,
        long revocationEpoch,
        UUID agentId,
        UUID principalUserId,
        MandateActionType actionType,
        String status,
        BigDecimal maxAmount,
        BigDecimal maxPerTransaction,
        String currency,
        List<UUID> allowedSupplierIds,
        BigDecimal humanApprovalAbove,
        Instant validFrom,
        Instant expiresAt,
        String signedPayloadJson,
        String signature,
        String signingKeyId,
        UUID createdBy,
        UUID approvedBy,
        Instant createdAt) {
}
