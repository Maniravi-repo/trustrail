package com.trustrail.api.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.trustrail.api.mandate.MandateActionType;
import com.trustrail.api.mandate.MandateAuditRepository;
import com.trustrail.api.mandate.MandateRecord;
import com.trustrail.api.mandate.MandateRepository;
import com.trustrail.api.mandate.MandateService;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;

class GatewayRevocationHeartbeatTest {

    @Test
    void heartbeatSchedulerPushesEpochForAllActiveTenantsAndContinuesAfterFailure() {
        UUID tenantA = UUID.randomUUID();
        UUID tenantB = UUID.randomUUID();
        List<UUID> pushed = new ArrayList<>();

        JdbcTemplate jdbc = new JdbcTemplate() {
            @Override
            public <T> List<T> queryForList(String sql, Class<T> elementType) {
                @SuppressWarnings("unchecked")
                List<T> result = (List<T>) List.of(tenantA, tenantB);
                return result;
            }
        };
        GatewayRevocationPushService pushService = new GatewayRevocationPushService(null, new ObjectMapper(), "") {
            @Override
            public int pushHeartbeat(UUID tenantId) {
                if (tenantId.equals(tenantA)) {
                    throw new RuntimeException("gateway offline");
                }
                pushed.add(tenantId);
                return 1;
            }
        };

        GatewayRevocationHeartbeatScheduler scheduler =
                new GatewayRevocationHeartbeatScheduler(jdbc, pushService);
        scheduler.tick();

        assertEquals(List.of(tenantB), pushed);
    }

    @Test
    void mandateRevokePushesIncrementedMandateEpochToGateways() {
        UUID tenantId = UUID.randomUUID();
        UUID userId = UUID.randomUUID();
        UUID mandateId = UUID.randomUUID();
        MandateRecord active = new MandateRecord(
                mandateId, tenantId, "mnd_key", 1, 1L, UUID.randomUUID(), userId,
                MandateActionType.INVOICE_PAYMENT, "ACTIVE",
                new BigDecimal("1000.00"), new BigDecimal("500.00"), "USD",
                List.of(UUID.randomUUID()), null, Instant.now(), Instant.now().plusSeconds(3600),
                "{}", "sig", "cred-1", userId, UUID.randomUUID(), Instant.now());
        MandateRecord revoked = new MandateRecord(
                mandateId, tenantId, "mnd_key", 1, 2L, active.agentId(), userId,
                MandateActionType.INVOICE_PAYMENT, "REVOKED",
                new BigDecimal("1000.00"), new BigDecimal("500.00"), "USD",
                active.allowedSupplierIds(), null, active.validFrom(), active.expiresAt(),
                "{}", "sig", "cred-1", userId, active.approvedBy(), active.createdAt());

        List<String> pushCalls = new ArrayList<>();
        MandateRepository repo = new MandateRepository(null, new ObjectMapper()) {
            @Override public Optional<MandateRecord> findByIdForUpdate(UUID t, UUID m) {
                return Optional.of(active);
            }
            @Override public MandateRecord updateStatus(UUID t, UUID m, String status) {
                return revoked;
            }
            @Override public long tenantRevocationEpoch(UUID t) {
                return 7L;
            }
        };
        MandateAuditRepository auditRepo = new MandateAuditRepository(null) {
            @Override public void revoked(UUID t, UUID u, MandateRecord m) { }
        };
        GatewayRevocationPushService pushService = new GatewayRevocationPushService(null, new ObjectMapper(), "") {
            @Override
            public int pushRevocation(UUID t, long tenantEpoch, String mId, long mandateEpoch) {
                pushCalls.add(t + ":" + tenantEpoch + ":" + mId + ":" + mandateEpoch);
                return 1;
            }
        };
        TenantContext tenantContext = new TenantContext(null) {
            @Override public void setTenant(UUID t) { }
        };

        MandateService service = new MandateService(
                repo, null, auditRepo, null, pushService, tenantContext, new ObjectMapper());
        TenantActor actor = new TenantActor(tenantId, userId, "sub-1", "ADMIN");

        var response = service.revoke(actor, mandateId);
        assertEquals("REVOKED", response.status());
        assertEquals(List.of(tenantId + ":7:" + mandateId + ":2"), pushCalls);
        assertTrue(true);
    }
}
