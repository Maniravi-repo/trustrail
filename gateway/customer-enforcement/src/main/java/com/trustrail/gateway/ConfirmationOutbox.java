package com.trustrail.gateway;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * Durable outbox contract for cloud execution confirmations.
 * Guarantees at-least-once delivery with idempotency keys across restarts and
 * concurrent workers via lease-based claiming (FOR UPDATE SKIP LOCKED in Postgres).
 */
public interface ConfirmationOutbox {

    void enqueue(String jti, String decisionId, String executionReference, String executionStatus);

    List<GatewayModels.OutboxRecord> claimBatch(int batchSize, Instant now, long leaseSeconds);

    void markSent(String jti, Instant now);

    void markFailed(String jti, String errorMessage, Instant now);

    Optional<GatewayModels.OutboxRecord> find(String jti);

    long countPending();

    long countDeadLetter();

    List<GatewayModels.OutboxRecord> listDeadLetter(int limit);

    /**
     * Controlled manual recovery: transitions a DEAD_LETTER confirmation record
     * back to PENDING (preserving its original idempotency key) so the scheduler
     * retries cloud confirmation ONLY. Never re-executes a downstream payment.
     */
    boolean requeueDeadLetter(String jti, String operatorId, String reason, Instant now);
}
