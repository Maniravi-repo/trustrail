package com.trustrail.api.policy;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.UUID;

import com.trustrail.api.authorization.AuthorizationEvaluationRequest;
import com.trustrail.api.mandate.MandateRecord;
import com.trustrail.api.supplier.BankAccountRecord;

public record PolicyEvaluationContext(
        UUID tenantId,
        AuthorizationEvaluationRequest request,
        MandateRecord mandate,
        boolean agentActive,
        boolean integrationActive,
        boolean integrationCircuitOpen,
        boolean supplierActive,
        BankAccountRecord bankAccount,
        BigDecimal totalReservedAmount,
        BigDecimal supplierRolling24hAmount,
        BigDecimal supplierRolling7dAmount,
        boolean duplicateInvoiceExists,
        boolean suspiciousInvoiceCharacters,
        Instant evaluatedAt,
        PolicySetRecord activePolicySet) {
}
