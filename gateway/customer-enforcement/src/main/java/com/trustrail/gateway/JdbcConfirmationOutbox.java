package com.trustrail.gateway;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * PostgreSQL-backed transactional confirmation outbox.
 * Uses FOR UPDATE SKIP LOCKED with time-bounded leases so multiple gateway
 * confirmation workers never claim the same pending record simultaneously,
 * and crashed workers release records automatically when their lease expires.
 */
@Component
@ConditionalOnProperty(name = "trustrail.gateway.ledger-mode", havingValue = "postgres")
public class JdbcConfirmationOutbox implements ConfirmationOutbox {

    private final JdbcTemplate jdbcTemplate;

    public JdbcConfirmationOutbox(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @Override
    @Transactional
    public void enqueue(String jti, String decisionId, String executionReference, String executionStatus) {
        String idempotencyKey = "gw-cnf-" + jti + "-" + executionStatus;
        jdbcTemplate.update("""
                INSERT INTO gateway_confirm_outbox (
                    jti, decision_id, execution_reference, execution_status,
                    idempotency_key, status, attempts, next_attempt_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 'PENDING', 0, now(), now())
                ON CONFLICT (jti) DO UPDATE SET
                    execution_reference = EXCLUDED.execution_reference,
                    execution_status = EXCLUDED.execution_status,
                    idempotency_key = EXCLUDED.idempotency_key,
                    status = CASE
                        WHEN gateway_confirm_outbox.execution_status = EXCLUDED.execution_status
                             AND gateway_confirm_outbox.status = 'SENT'
                        THEN 'SENT'
                        ELSE 'PENDING'
                    END,
                    attempts = CASE
                        WHEN gateway_confirm_outbox.execution_status = EXCLUDED.execution_status
                        THEN gateway_confirm_outbox.attempts
                        ELSE 0
                    END,
                    next_attempt_at = CASE
                        WHEN gateway_confirm_outbox.execution_status = EXCLUDED.execution_status
                             AND gateway_confirm_outbox.status = 'SENT'
                        THEN gateway_confirm_outbox.next_attempt_at
                        ELSE now()
                    END,
                    last_error = CASE
                        WHEN gateway_confirm_outbox.execution_status = EXCLUDED.execution_status
                        THEN gateway_confirm_outbox.last_error
                        ELSE NULL
                    END,
                    updated_at = now()
                """, jti, decisionId, executionReference, executionStatus, idempotencyKey);
    }

    @Override
    @Transactional
    public List<GatewayModels.OutboxRecord> claimBatch(int batchSize, Instant now, long leaseSeconds) {
        Timestamp nowTs = Timestamp.from(now);
        Timestamp leaseUntil = Timestamp.from(now.plusSeconds(Math.max(leaseSeconds, 1)));
        List<String> ids = jdbcTemplate.query("""
                SELECT jti
                FROM gateway_confirm_outbox
                WHERE status = 'PENDING' AND next_attempt_at <= ?
                ORDER BY next_attempt_at ASC
                LIMIT ?
                FOR UPDATE SKIP LOCKED
                """, (rs, n) -> rs.getString(1), nowTs, Math.max(batchSize, 1));
        if (ids.isEmpty()) {
            return List.of();
        }
        for (String jti : ids) {
            jdbcTemplate.update("""
                    UPDATE gateway_confirm_outbox
                    SET next_attempt_at = ?, updated_at = ?
                    WHERE jti = ? AND status = 'PENDING'
                    """, leaseUntil, nowTs, jti);
        }
        return ids.stream()
                .map(this::find)
                .flatMap(Optional::stream)
                .toList();
    }

    @Override
    @Transactional
    public void markSent(String jti, Instant now) {
        Timestamp ts = Timestamp.from(now);
        jdbcTemplate.update("""
                UPDATE gateway_confirm_outbox
                SET status = 'SENT', sent_at = ?, updated_at = ?, last_error = NULL
                WHERE jti = ?
                """, ts, ts, jti);
    }

    @Override
    @Transactional
    public void markFailed(String jti, String errorMessage, Instant now) {
        Optional<GatewayModels.OutboxRecord> opt = find(jti);
        if (opt.isEmpty()) {
            return;
        }
        GatewayModels.OutboxRecord current = opt.get();
        if ("SENT".equals(current.status())) {
            return;
        }
        int nextAttempts = current.attempts() + 1;
        boolean deadLetter = nextAttempts >= current.maxAttempts();
        long backoffSeconds = Math.min(300L, 1L << Math.min(nextAttempts, 8));
        Instant nextAttempt = now.plusSeconds(backoffSeconds);
        String truncated = errorMessage == null ? "unknown error"
                : errorMessage.length() > 1000 ? errorMessage.substring(0, 1000) : errorMessage;
        jdbcTemplate.update("""
                UPDATE gateway_confirm_outbox
                SET status = ?, attempts = ?, next_attempt_at = ?, last_error = ?, updated_at = ?
                WHERE jti = ? AND status <> 'SENT'
                """, deadLetter ? "DEAD_LETTER" : "PENDING",
                nextAttempts, Timestamp.from(nextAttempt), truncated, Timestamp.from(now), jti);
    }

    @Override
    public Optional<GatewayModels.OutboxRecord> find(String jti) {
        List<GatewayModels.OutboxRecord> rows = jdbcTemplate.query("""
                SELECT jti, decision_id, execution_reference, execution_status,
                       idempotency_key, status, attempts, max_attempts,
                       next_attempt_at, last_error
                FROM gateway_confirm_outbox
                WHERE jti = ?
                """, this::mapRow, jti);
        return rows.stream().findFirst();
    }

    @Override
    public long countPending() {
        Long count = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM gateway_confirm_outbox WHERE status = 'PENDING'", Long.class);
        return count == null ? 0L : count;
    }

    private GatewayModels.OutboxRecord mapRow(ResultSet rs, int rowNum) throws SQLException {
        return new GatewayModels.OutboxRecord(
                rs.getString("jti"),
                rs.getString("decision_id"),
                rs.getString("execution_reference"),
                rs.getString("execution_status"),
                rs.getString("idempotency_key"),
                rs.getString("status"),
                rs.getInt("attempts"),
                rs.getInt("max_attempts"),
                rs.getTimestamp("next_attempt_at").toInstant(),
                rs.getString("last_error"));
    }
}
