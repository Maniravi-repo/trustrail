package com.trustrail.api.reconciliation;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.trustrail.api.audit.AuditChainWriter;
import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantContext;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

class ReconciliationRailResetTest {

    @Test
    void f22DualControlRailResetRejectsSelfApprovalAndHealthyRailsAndResetsOnDistinctApprover() {
        UUID tenantId = UUID.randomUUID();
        UUID makerId = UUID.randomUUID();
        UUID checkerId = UUID.randomUUID();
        UUID reqId = UUID.randomUUID();
        AtomicBoolean markedHealthy = new AtomicBoolean(false);
        AtomicBoolean healthyFeed = new AtomicBoolean(false);

        ReconciliationRepository repo = new ReconciliationRepository(null, new ObjectMapper()) {
            @Override
            public Optional<FeedState> findFeedForUpdate(UUID t, String rail) {
                return Optional.of(new FeedState("c1", new BigDecimal("100.00"),
                        healthyFeed.get() ? "HEALTHY" : "FAILED"));
            }
            @Override
            public UUID insertResetRequest(UUID t, String rail, String reason, String ref, UUID requestedBy) {
                return reqId;
            }
            @Override
            public Optional<Map<String, Object>> findResetRequestForUpdate(UUID t, String rail, UUID id) {
                return Optional.of(Map.of(
                        "id", reqId, "rail", rail, "requestedBy", makerId, "status", "PENDING_APPROVAL"));
            }
            @Override
            public void approveResetRequest(UUID t, UUID id, UUID approvedBy, String note) { }
            @Override
            public void markFeedHealthy(UUID t, String rail) {
                markedHealthy.set(true);
            }
        };
        AuditChainWriter audit = new AuditChainWriter(null, null) {
            @Override
            public void append(
                    UUID t, UUID actor, String type, String resType, UUID resId, Map<String, Object> payload) {
            }
        };
        TenantContext ctx = new TenantContext(null) {
            @Override public void setTenant(UUID t) { }
        };
        ReconciliationService service = new ReconciliationService(repo, audit, null, ctx);
        TenantActor maker = new TenantActor(tenantId, makerId, "maker", "ADMIN");
        TenantActor checker = new TenantActor(tenantId, checkerId, "checker", "FINANCE");

        // Healthy rail cannot be reset (409).
        healthyFeed.set(true);
        assertEquals(HttpStatus.CONFLICT, assertThrows(ResponseStatusException.class,
                () -> service.requestRailReset(maker, "WIRE", "reason", "ev-1")).getStatusCode());

        // Failed rail creates pending reset request.
        healthyFeed.set(false);
        assertEquals("PENDING_APPROVAL", service.requestRailReset(maker, "WIRE", "Investigated", "BANK-STMT-9").get("status"));

        // Self-approval MUST fail (403).
        assertEquals(HttpStatus.FORBIDDEN, assertThrows(ResponseStatusException.class,
                () -> service.approveRailReset(maker, "WIRE", reqId, "self")).getStatusCode());
        assertEquals(false, markedHealthy.get());

        // Distinct approver transitions FAILED -> HEALTHY.
        Map<String, Object> approved = service.approveRailReset(checker, "WIRE", reqId, "Verified against statement");
        assertEquals("APPROVED", approved.get("status"));
        assertEquals("HEALTHY", approved.get("feedHealth"));
        assertTrue(markedHealthy.get());
    }
}
