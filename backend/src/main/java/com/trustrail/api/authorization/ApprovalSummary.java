package com.trustrail.api.authorization;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.UUID;

public record ApprovalSummary(
        UUID id,
        UUID authorizationRequestId,
        String status,
        UUID requestedBy,
        UUID agentId,
        UUID mandateId,
        String integrationId,
        UUID supplierId,
        String supplierName,
        UUID bankAccountId,
        String maskedAccount,
        String invoiceReference,
        String actionType,
        BigDecimal amount,
        String currency,
        String decision,
        String transactionHash,
        Instant expiresAt) {

    public static ApprovalSummary from(ApprovalWorkflowRepository.ApprovalRecord approval) {
        String status = approval.status();
        if ("PENDING".equals(status) && !approval.expiresAt().isAfter(Instant.now())) {
            status = "EXPIRED";
        }
        return new ApprovalSummary(
                approval.id(), approval.authorizationRequestId(), status, approval.requestedBy(),
                approval.agentId(), approval.mandateId(), approval.integrationId(), approval.supplierId(),
                approval.supplierName(), approval.bankAccountId(), approval.maskedAccount(),
                approval.invoiceReference(), approval.actionType(), approval.amount(),
                approval.currency(), approval.currentDecision(),
                approval.transactionHash(), approval.expiresAt());
    }
}
