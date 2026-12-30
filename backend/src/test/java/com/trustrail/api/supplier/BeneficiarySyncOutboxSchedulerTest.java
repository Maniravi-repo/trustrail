package com.trustrail.api.supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;

class BeneficiarySyncOutboxSchedulerTest {

    @Test
    void ticksAllActiveTenantsIsolatesFailuresAndAlertsOnDeadLetters() {
        UUID failingTenant = UUID.randomUUID();
        UUID healthyTenant = UUID.randomUUID();
        List<UUID> processed = new ArrayList<>();

        JdbcTemplate jdbcStub = new JdbcTemplate() {
            @Override
            public <T> List<T> queryForList(String sql, Class<T> elementType) {
                @SuppressWarnings("unchecked")
                List<T> rows = (List<T>) List.of(failingTenant, healthyTenant);
                return rows;
            }
        };

        BeneficiarySyncOutboxService outboxStub = new BeneficiarySyncOutboxService(
                null, null, null, null, null, 8) {
            @Override
            public Map<String, Integer> processPending(UUID tenantId, int limit, Instant now) {
                processed.add(tenantId);
                if (tenantId.equals(failingTenant)) {
                    throw new IllegalStateException("Simulated tenant failure");
                }
                return Map.of("attempted", 2, "sent", 1, "retried", 0, "deadLettered", 1);
            }

            @Override
            public long deadLetterCount(UUID tenantId) {
                return tenantId.equals(healthyTenant) ? 1L : 0L;
            }
        };

        Logger logger = (Logger) LoggerFactory.getLogger(BeneficiarySyncOutboxScheduler.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            new BeneficiarySyncOutboxScheduler(jdbcStub, outboxStub, 25).tick();
        } finally {
            logger.detachAppender(appender);
        }

        assertEquals(List.of(failingTenant, healthyTenant), processed);
        assertTrue(appender.list.stream().anyMatch(e ->
                e.getLevel() == Level.ERROR && e.getFormattedMessage().contains("Simulated tenant failure")));
        assertTrue(appender.list.stream().anyMatch(e ->
                e.getLevel() == Level.ERROR
                        && e.getFormattedMessage().contains("CRITICAL")
                        && e.getFormattedMessage().contains("DEAD_LETTER")
                        && e.getFormattedMessage().contains(healthyTenant.toString())));
    }
}
