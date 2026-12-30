package com.trustrail.api.security;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Automatic per-tenant scheduler dispatching queued HTTPS security alert
 * webhooks without requiring manual admin triggers (F-23).
 */
@Component
@EnableScheduling
@ConditionalOnProperty(
        name = "trustrail.alerts.scheduler-enabled",
        havingValue = "true")
public class SecurityAlertWebhookScheduler {

    private static final Logger LOGGER = LoggerFactory.getLogger(SecurityAlertWebhookScheduler.class);

    private final JdbcTemplate jdbcTemplate;
    private final SecurityAlertWebhookDispatcher dispatcher;
    private final int batchSize;

    @Autowired
    public SecurityAlertWebhookScheduler(
            JdbcTemplate jdbcTemplate,
            SecurityAlertWebhookDispatcher dispatcher,
            @Value("${trustrail.alerts.batch-size:25}") int batchSize) {
        this.jdbcTemplate = jdbcTemplate;
        this.dispatcher = dispatcher;
        this.batchSize = Math.max(batchSize, 1);
    }

    @Scheduled(fixedDelayString = "${trustrail.alerts.poll-interval-ms:15000}")
    public void tick() {
        List<UUID> activeTenants = jdbcTemplate.queryForList(
                "SELECT id FROM tenants WHERE status = 'ACTIVE'", UUID.class);
        for (UUID tenantId : activeTenants) {
            try {
                Map<String, Object> result = dispatcher.dispatchQueuedForTenant(tenantId, batchSize);
                int sent = (Integer) result.getOrDefault("sent", 0);
                int failed = (Integer) result.getOrDefault("failed", 0);
                if (sent > 0 || failed > 0) {
                    LOGGER.info("Security alert webhook scheduler tenant={} sent={} failed={}",
                            tenantId, sent, failed);
                }
            } catch (Exception exception) {
                LOGGER.warn("Security alert webhook scheduler failed for tenant {} (continuing): {}",
                        tenantId, exception.getMessage());
            }
        }
    }
}
