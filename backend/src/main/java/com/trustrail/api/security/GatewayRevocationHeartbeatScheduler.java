package com.trustrail.api.security;

import java.util.List;
import java.util.UUID;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Periodically pushes each active tenant's current {@code revocation_epoch}
 * to its active customer enforcement gateways over HTTPS/mTLS so gateways
 * maintain a fresh revocation heartbeat within {@code maxRevocationStalenessSeconds}
 * without weakening fail-closed enforcement (N-01, F-10).
 */
@Component
@EnableScheduling
@ConditionalOnProperty(
        name = "trustrail.gateway.revocation-heartbeat.scheduler-enabled",
        havingValue = "true")
public class GatewayRevocationHeartbeatScheduler {

    private static final Logger LOGGER = LoggerFactory.getLogger(GatewayRevocationHeartbeatScheduler.class);

    private final JdbcTemplate jdbcTemplate;
    private final GatewayRevocationPushService revocationPushService;

    @Autowired
    public GatewayRevocationHeartbeatScheduler(
            JdbcTemplate jdbcTemplate,
            GatewayRevocationPushService revocationPushService) {
        this.jdbcTemplate = jdbcTemplate;
        this.revocationPushService = revocationPushService;
    }

    @Scheduled(fixedDelayString = "${trustrail.gateway.revocation-heartbeat.interval-ms:10000}")
    public void tick() {
        List<UUID> activeTenants = jdbcTemplate.queryForList(
                "SELECT id FROM tenants WHERE status = 'ACTIVE'", UUID.class);
        for (UUID tenantId : activeTenants) {
            try {
                int pushed = revocationPushService.pushHeartbeat(tenantId);
                if (pushed > 0) {
                    LOGGER.debug("Revocation heartbeat pushed to {} gateway(s) for tenant {}", pushed, tenantId);
                }
            } catch (Exception exception) {
                LOGGER.warn("Revocation heartbeat failed for tenant {} (continuing other tenants): {}",
                        tenantId, exception.getMessage());
            }
        }
    }
}
