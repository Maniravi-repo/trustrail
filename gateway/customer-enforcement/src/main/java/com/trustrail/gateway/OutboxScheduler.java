package com.trustrail.gateway;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Configurable automatic scheduler driving {@link OutboxWorker} and alerting
 * on DEAD_LETTER confirmation records. Disabled by default in unit tests;
 * enable in production via trustrail.gateway.outbox.scheduler-enabled=true.
 */
@Component
@ConditionalOnProperty(name = "trustrail.gateway.outbox.scheduler-enabled", havingValue = "true")
public class OutboxScheduler {

    private static final Logger LOGGER = LoggerFactory.getLogger(OutboxScheduler.class);

    private final OutboxWorker outboxWorker;
    private final ConfirmationOutbox outbox;
    private final int batchSize;

    public OutboxScheduler(
            OutboxWorker outboxWorker,
            ConfirmationOutbox outbox,
            @Value("${trustrail.gateway.outbox.batch-size:25}") int batchSize) {
        this.outboxWorker = outboxWorker;
        this.outbox = outbox;
        this.batchSize = Math.max(batchSize, 1);
    }

    @Scheduled(fixedDelayString = "${trustrail.gateway.outbox.poll-interval-ms:5000}")
    public void tick() {
        int sent = outboxWorker.runOnce(batchSize, java.time.Instant.now(), 30L);
        if (sent > 0) {
            LOGGER.info("Outbox scheduler delivered {} pending cloud confirmation(s)", sent);
        }
        long deadLetters = outbox.countDeadLetter();
        if (deadLetters > 0) {
            LOGGER.error("CRITICAL: {} confirmation outbox record(s) are in DEAD_LETTER state and require manual reconciliation",
                    deadLetters);
        }
    }
}
