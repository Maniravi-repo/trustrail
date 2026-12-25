package com.trustrail.api.mandate;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record MandateResponse(
        UUID id,
        String mandateKey,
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
        UUID createdBy,
        UUID approvedBy,
        Instant createdAt,
        String signingKeyId) {

    public static MandateResponse from(MandateRecord mandate) {
        return new MandateResponse(
                mandate.id(), mandate.mandateKey(), mandate.agentId(), mandate.principalUserId(),
                mandate.actionType(), mandate.status(), mandate.maxAmount(), mandate.maxPerTransaction(),
                mandate.currency(), mandate.allowedSupplierIds(), mandate.humanApprovalAbove(),
                mandate.validFrom(), mandate.expiresAt(), mandate.createdBy(), mandate.approvedBy(),
                mandate.createdAt(), mandate.signingKeyId());
    }
}
