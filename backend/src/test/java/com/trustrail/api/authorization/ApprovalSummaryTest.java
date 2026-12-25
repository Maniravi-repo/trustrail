package com.trustrail.api.authorization;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.UUID;

import org.junit.jupiter.api.Test;

class ApprovalSummaryTest {

    private static final UUID APPROVAL_ID = UUID.fromString("11111111-1111-4111-8111-111111111111");
    private static final UUID TENANT_ID = UUID.fromString("22222222-2222-4222-8222-222222222222");
    private static final UUID DECISION_ID = UUID.fromString("33333333-3333-4333-8333-333333333333");
    private static final UUID REQUESTER_ID = UUID.fromString("44444444-4444-4444-8444-444444444444");
    private static final UUID AGENT_ID = UUID.fromString("55555555-5555-4555-8555-555555555555");
    private static final UUID MANDATE_ID = UUID.fromString("66666666-6666-4666-8666-666666666666");
    private static final UUID SUPPLIER_ID = UUID.fromString("77777777-7777-4777-8777-777777777777");
    private static final UUID BANK_ACCOUNT_ID = UUID.fromString("88888888-8888-4888-8888-888888888888");

    @Test
    void marksExpiredPendingApprovalAsExpired() {
        ApprovalSummary summary = ApprovalSummary.from(approval("PENDING", Instant.now().minusSeconds(1)));

        assertEquals("EXPIRED", summary.status());
    }

    @Test
    void keepsUnexpiredPendingApprovalPending() {
        ApprovalSummary summary = ApprovalSummary.from(approval("PENDING", Instant.now().plusSeconds(60)));

        assertEquals("PENDING", summary.status());
    }

    @Test
    void preservesFinalApprovalStatusAfterExpiry() {
        ApprovalSummary summary = ApprovalSummary.from(approval("APPROVED", Instant.now().minusSeconds(60)));

        assertEquals("APPROVED", summary.status());
    }

    private static ApprovalWorkflowRepository.ApprovalRecord approval(String status, Instant expiresAt) {
        return new ApprovalWorkflowRepository.ApprovalRecord(
                APPROVAL_ID,
                TENANT_ID,
                DECISION_ID,
                null,
                status,
                null,
                "sha256:test",
                expiresAt,
                REQUESTER_ID,
                AGENT_ID,
                MANDATE_ID,
                "trustrail-local-integration",
                SUPPLIER_ID,
                "Local test supplier",
                BANK_ACCOUNT_ID,
                "LOCAL-TEST-0001",
                "LOCAL-E2E-INVOICE",
                "INVOICE_PAYMENT",
                new BigDecimal("0.49"),
                "USD",
                "REQUIRE_APPROVAL",
                "sha256:test");
    }
}
