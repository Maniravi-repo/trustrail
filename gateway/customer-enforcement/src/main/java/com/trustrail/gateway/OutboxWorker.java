package com.trustrail.gateway;

import java.time.Instant;
import java.util.List;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Lease-based confirmation outbox dispatcher.
 * Safe to run across multiple concurrent gateway replicas: each worker claims
 * distinct PENDING records (FOR UPDATE SKIP LOCKED), delivers outside the DB
 * transaction using the persisted idempotency key, and marks SENT or schedules
 * exponential-backoff retry.
 */
@Component
public class OutboxWorker {

    private static final Logger LOGGER = LoggerFactory.getLogger(OutboxWorker.class);
    private static final int DEFAULT_BATCH_SIZE = 25;
    private static final long DEFAULT_LEASE_SECONDS = 30L;

    private final ConfirmationOutbox outbox;
    private final CloudControlPlaneClient cloudClient;

    public OutboxWorker(ConfirmationOutbox outbox, CloudControlPlaneClient cloudClient) {
        this.outbox = outbox;
        this.cloudClient = cloudClient;
    }

    public int runOnce() {
        return runOnce(DEFAULT_BATCH_SIZE, Instant.now(), DEFAULT_LEASE_SECONDS);
    }

    public int runOnce(int batchSize, Instant now, long leaseSeconds) {
        List<GatewayModels.OutboxRecord> claimed = outbox.claimBatch(batchSize, now, leaseSeconds);
        int sent = 0;
        for (GatewayModels.OutboxRecord rec : claimed) {
            try {
                cloudClient.confirm(
                        rec.decisionId(),
                        rec.executionReference(),
                        rec.executionStatus(),
                        rec.idempotencyKey());
                outbox.markSent(rec.jti(), Instant.now());
                sent++;
            } catch (Exception exception) {
                LOGGER.warn("Outbox confirmation delivery failed (jti={}, attempt={}): {}",
                        rec.jti(), rec.attempts() + 1, exception.getMessage());
                outbox.markFailed(rec.jti(), exception.getMessage(), Instant.now());
            }
        }
        return sent;
    }
}
