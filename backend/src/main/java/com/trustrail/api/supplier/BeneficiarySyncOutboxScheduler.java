package com.trustrail.api.supplier;

import java.time.Instant;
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
 * Automatic background scheduler driving {@link BeneficiarySyncOutboxService}
 * across all active tenants while respecting PostgreSQL {@code FORCE RLS}.
 *
 * <p>Activated via {@code trustrail.gateway.beneficiary-sync.scheduler-enabled=true}.
 * Retries due {@code PENDING} updates with bounded exponential backoff and logs
 * {@code ERROR CRITICAL} whenever {@code DEAD_LETTER} records exist.
 */
@Component
@EnableScheduling
@ConditionalOnProperty(
        name = "trustrail.gateway.beneficiary-sync.scheduler-enabled",
        havingValue = "true")
public class BeneficiarySyncOutboxScheduler {

    private static final Logger LOGGER = LoggerFactory.getLogger(BeneficiarySyncOutboxScheduler.class);

    private final JdbcTemplate jdbcTemplate;
    private final BeneficiarySyncOutboxService outboxService;
    private final int batchSize;

    @Autowired
    public BeneficiarySyncOutboxScheduler(
            JdbcTemplate jdbcTemplate,
            BeneficiarySyncOutboxService outboxService,
            @Value("${trustrail.gateway.beneficiary-sync.batch-size:25}") int batchSize) {
        this.jdbcTemplate = jdbcTemplate;
        this.outboxService = outboxService;
        this.batchSize = Math.max(batchSize, 1);
    }

    @Scheduled(fixedDelayString = "${trustrail.gateway.beneficiary-sync.poll-interval-ms:10000}")
    public void tick() {
        Instant now = Instant.now();
        List<UUID> activeTenants = jdbcTemplate.queryForList(
                "SELECT id FROM tenants WHERE status = 'ACTIVE'", UUID.class);
        for (UUID tenantId : activeTenants) {
            try {
                Map<String, Integer> result = outboxService.processPending(tenantId, batchSize, now);
                int sent = result.getOrDefault("sent", 0);
                int deadLettered = result.getOrDefault("deadLettered", 0);
                if (sent > 0) {
                    LOGGER.info("Beneficiary sync scheduler delivered {} acknowledged update(s) for tenant {}",
                            sent, tenantId);
                }
                if (deadLettered > 0) {
                    LOGGER.error("CRITICAL: beneficiary sync scheduler moved {} record(s) to DEAD_LETTER for tenant {}",
                            deadLettered, tenantId);
                }
                long remainingDeadLetters = outboxService.deadLetterCount(tenantId);
                if (remainingDeadLetters > 0) {
                    LOGGER.error("CRITICAL: tenant {} has {} beneficiary sync outbox record(s) in DEAD_LETTER state",
                            tenantId, remainingDeadLetters);
                }
            } catch (Exception exception) {
                LOGGER.error("Beneficiary sync scheduler failed for tenant {} (continuing other tenants): {}",
                        tenantId, exception.getMessage());
            }
        }
    }
}
