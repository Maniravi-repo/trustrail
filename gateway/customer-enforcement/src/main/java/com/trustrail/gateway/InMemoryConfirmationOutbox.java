package com.trustrail.gateway;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

/**
 * In-memory outbox for local file-mode development and unit tests only.
 * Production deployments MUST use {@link JdbcConfirmationOutbox} (ledger-mode=postgres).
 */
@Component
@ConditionalOnProperty(name = "trustrail.gateway.ledger-mode", havingValue = "file", matchIfMissing = true)
public class InMemoryConfirmationOutbox implements ConfirmationOutbox {

    private static final int MAX_ATTEMPTS = 8;
    private final Map<String, GatewayModels.OutboxRecord> records = new ConcurrentHashMap<>();

    @Override
    public synchronized void enqueue(String jti, String decisionId, String executionReference, String executionStatus) {
        String key = "gw-cnf-" + jti + "-" + executionStatus;
        GatewayModels.OutboxRecord existing = records.get(jti);
        if (existing != null && executionStatus.equals(existing.executionStatus()) && "SENT".equals(existing.status())) {
            return;
        }
        records.put(jti, new GatewayModels.OutboxRecord(
                jti, decisionId, executionReference, executionStatus, key,
                "PENDING", 0, MAX_ATTEMPTS, Instant.EPOCH, null));
    }

    @Override
    public synchronized List<GatewayModels.OutboxRecord> claimBatch(int batchSize, Instant now, long leaseSeconds) {
        List<GatewayModels.OutboxRecord> claimed = new ArrayList<>();
        for (GatewayModels.OutboxRecord rec : records.values()) {
            if (claimed.size() >= batchSize) {
                break;
            }
            if ("PENDING".equals(rec.status()) && !rec.nextAttemptAt().isAfter(now)) {
                GatewayModels.OutboxRecord leased = new GatewayModels.OutboxRecord(
                        rec.jti(), rec.decisionId(), rec.executionReference(), rec.executionStatus(),
                        rec.idempotencyKey(), rec.status(), rec.attempts(), rec.maxAttempts(),
                        now.plusSeconds(Math.max(leaseSeconds, 1)), rec.lastError());
                records.put(rec.jti(), leased);
                claimed.add(leased);
            }
        }
        return claimed;
    }

    @Override
    public synchronized void markSent(String jti, Instant now) {
        GatewayModels.OutboxRecord rec = records.get(jti);
        if (rec == null) {
            return;
        }
        records.put(jti, new GatewayModels.OutboxRecord(
                rec.jti(), rec.decisionId(), rec.executionReference(), rec.executionStatus(),
                rec.idempotencyKey(), "SENT", rec.attempts(), rec.maxAttempts(), rec.nextAttemptAt(), null));
    }

    @Override
    public synchronized void markFailed(String jti, String errorMessage, Instant now) {
        GatewayModels.OutboxRecord rec = records.get(jti);
        if (rec == null || "SENT".equals(rec.status())) {
            return;
        }
        int attempts = rec.attempts() + 1;
        boolean dead = attempts >= rec.maxAttempts();
        long backoff = Math.min(300L, 1L << Math.min(attempts, 8));
        records.put(jti, new GatewayModels.OutboxRecord(
                rec.jti(), rec.decisionId(), rec.executionReference(), rec.executionStatus(),
                rec.idempotencyKey(), dead ? "DEAD_LETTER" : "PENDING",
                attempts, rec.maxAttempts(), now.plusSeconds(backoff), errorMessage));
    }

    @Override
    public Optional<GatewayModels.OutboxRecord> find(String jti) {
        return Optional.ofNullable(records.get(jti));
    }

    @Override
    public long countPending() {
        return records.values().stream().filter(r -> "PENDING".equals(r.status())).count();
    }

    @Override
    public long countDeadLetter() {
        return records.values().stream().filter(r -> "DEAD_LETTER".equals(r.status())).count();
    }

    @Override
    public List<GatewayModels.OutboxRecord> listDeadLetter(int limit) {
        return records.values().stream()
                .filter(r -> "DEAD_LETTER".equals(r.status()))
                .limit(Math.min(Math.max(limit, 1), 200))
                .toList();
    }

    @Override
    public synchronized boolean requeueDeadLetter(String jti, String operatorId, String reason, Instant now) {
        GatewayModels.OutboxRecord rec = records.get(jti);
        if (rec == null || !"DEAD_LETTER".equals(rec.status())) {
            return false;
        }
        String note = "REQUEUED by " + operatorId.trim() + ": " + reason.trim();
        if (note.length() > 1000) {
            note = note.substring(0, 1000);
        }
        records.put(jti, new GatewayModels.OutboxRecord(
                rec.jti(), rec.decisionId(), rec.executionReference(), rec.executionStatus(),
                rec.idempotencyKey(), "PENDING", 0, rec.maxAttempts(), now, note));
        return true;
    }
}
