package com.trustrail.api.reconciliation;

import java.math.BigDecimal;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class ReconciliationRepository {

    private final JdbcTemplate jdbcTemplate;

    public ReconciliationRepository(JdbcTemplate jdbcTemplate, ObjectMapper objectMapper) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public Optional<FeedState> findFeedForUpdate(UUID tenantId, String rail) {
        List<FeedState> rows = jdbcTemplate.query("""
                SELECT last_cursor, last_closing_balance, feed_health
                FROM reconciliation_feeds
                WHERE tenant_id = ? AND rail = ?
                FOR UPDATE
                """, (rs, n) -> new FeedState(
                rs.getString("last_cursor"),
                rs.getBigDecimal("last_closing_balance"),
                rs.getString("feed_health")), tenantId, rail);
        return rows.stream().findFirst();
    }

    public void upsertFeed(
            UUID tenantId, String rail, String currency, String cursor,
            BigDecimal openingBalance, BigDecimal closingBalance, String feedHealth) {
        jdbcTemplate.update("""
                INSERT INTO reconciliation_feeds (
                    tenant_id, rail, currency, last_cursor, last_opening_balance,
                    last_closing_balance, feed_health, last_heartbeat_at, last_fetched_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, now(), now(), now())
                ON CONFLICT (tenant_id, rail) DO UPDATE SET
                    currency = EXCLUDED.currency,
                    last_cursor = EXCLUDED.last_cursor,
                    last_opening_balance = EXCLUDED.last_opening_balance,
                    last_closing_balance = EXCLUDED.last_closing_balance,
                    feed_health = EXCLUDED.feed_health,
                    last_heartbeat_at = now(),
                    last_fetched_at = now(),
                    updated_at = now()
                """, tenantId, rail, currency, cursor, openingBalance, closingBalance, feedHealth);
    }

    public Optional<ExecutionMatch> findExecutionByReference(UUID tenantId, String executionReference) {
        if (executionReference == null || executionReference.isBlank()) {
            return Optional.empty();
        }
        List<ExecutionMatch> rows = jdbcTemplate.query("""
                SELECT er.authorization_request_id, ar.amount, ar.currency,
                       ar.action_payload -> 'action' ->> 'beneficiaryFingerprint' AS beneficiary_fp
                FROM execution_receipts er
                JOIN authorization_requests ar
                  ON ar.tenant_id = er.tenant_id AND ar.id = er.authorization_request_id
                WHERE er.tenant_id = ? AND er.execution_reference = ?
                """, (rs, n) -> new ExecutionMatch(
                rs.getObject("authorization_request_id", UUID.class),
                rs.getBigDecimal("amount"),
                rs.getString("currency").trim(),
                rs.getString("beneficiary_fp")), tenantId, executionReference);
        return rows.stream().findFirst();
    }

    public UUID insertEventIfAbsent(
            UUID tenantId, String rail, String bankTxRef, String beneficiaryFingerprint,
            BigDecimal amount, String currency, String classification,
            UUID matchedDecisionId, String detail, Instant occurredAt) {
        List<UUID> inserted = jdbcTemplate.query("""
                INSERT INTO reconciliation_events (
                    tenant_id, rail, bank_tx_ref, beneficiary_fingerprint,
                    amount, currency, classification, matched_decision_id, detail, occurred_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (tenant_id, bank_tx_ref) DO NOTHING
                RETURNING id
                """, (rs, n) -> rs.getObject(1, UUID.class),
                tenantId, rail, bankTxRef, beneficiaryFingerprint, amount, currency,
                classification, matchedDecisionId, detail, Timestamp.from(occurredAt));
        return inserted.stream().findFirst().orElse(null);
    }

    public List<FeedSummary> listFeeds(UUID tenantId) {
        return jdbcTemplate.query("""
                SELECT rail, currency, last_cursor, last_closing_balance, feed_health, last_fetched_at
                FROM reconciliation_feeds
                WHERE tenant_id = ?
                ORDER BY rail
                """, (rs, n) -> new FeedSummary(
                rs.getString("rail"),
                rs.getString("currency").trim(),
                rs.getString("last_cursor"),
                rs.getBigDecimal("last_closing_balance"),
                rs.getString("feed_health"),
                rs.getTimestamp("last_fetched_at") == null ? null : rs.getTimestamp("last_fetched_at").toInstant()),
                tenantId);
    }

    public List<ReconciliationBatchResponse.EventSummary> listEvents(UUID tenantId, int limit) {
        return jdbcTemplate.query("""
                SELECT id, bank_tx_ref, classification, matched_decision_id, detail
                FROM reconciliation_events
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                LIMIT ?
                """, (rs, n) -> new ReconciliationBatchResponse.EventSummary(
                rs.getObject("id", UUID.class),
                rs.getString("bank_tx_ref"),
                rs.getString("classification"),
                rs.getObject("matched_decision_id", UUID.class),
                rs.getString("detail")), tenantId, limit);
    }

    public UUID insertResetRequest(
            UUID tenantId, String rail, String reason, String evidenceRef, UUID requestedBy) {
        return jdbcTemplate.queryForObject("""
                INSERT INTO reconciliation_feed_reset_requests (
                    tenant_id, rail, reason, evidence_ref, requested_by
                ) VALUES (?, ?, ?, ?, ?)
                RETURNING id
                """, UUID.class, tenantId, rail, reason, evidenceRef, requestedBy);
    }

    public Optional<Map<String, Object>> findResetRequestForUpdate(UUID tenantId, String rail, UUID requestId) {
        List<Map<String, Object>> rows = jdbcTemplate.query("""
                SELECT id, rail, requested_by, status
                FROM reconciliation_feed_reset_requests
                WHERE tenant_id = ? AND rail = ? AND id = ?
                FOR UPDATE
                """, (rs, n) -> Map.of(
                "id", rs.getObject("id", UUID.class),
                "rail", rs.getString("rail"),
                "requestedBy", rs.getObject("requested_by", UUID.class),
                "status", rs.getString("status")), tenantId, rail, requestId);
        return rows.stream().findFirst();
    }

    public void approveResetRequest(UUID tenantId, UUID requestId, UUID approvedBy, String decisionNote) {
        jdbcTemplate.update("""
                UPDATE reconciliation_feed_reset_requests
                SET status = 'APPROVED', approved_by = ?, decision_note = ?, decided_at = now()
                WHERE tenant_id = ? AND id = ? AND status = 'PENDING_APPROVAL'
                """, approvedBy, decisionNote, tenantId, requestId);
    }

    public int rejectResetRequest(UUID tenantId, String rail, UUID requestId, UUID rejectedBy, String decisionNote) {
        return jdbcTemplate.update("""
                UPDATE reconciliation_feed_reset_requests
                SET status = 'REJECTED', approved_by = ?, decision_note = ?, decided_at = now()
                WHERE tenant_id = ? AND rail = ? AND id = ? AND status = 'PENDING_APPROVAL'
                """, rejectedBy, decisionNote, tenantId, rail, requestId);
    }

    public void markFeedHealthy(UUID tenantId, String rail) {
        jdbcTemplate.update("""
                UPDATE reconciliation_feeds
                SET feed_health = 'HEALTHY', updated_at = now()
                WHERE tenant_id = ? AND rail = ?
                """, tenantId, rail);
    }

    public boolean isRailFeedHealthy(UUID tenantId, String rail) {
        List<String> healths = jdbcTemplate.query("""
                SELECT feed_health FROM reconciliation_feeds
                WHERE tenant_id = ? AND rail = ?
                """, (rs, n) -> rs.getString("feed_health"), tenantId, rail);
        // No feed registered yet does not block sandbox traffic; once a feed exists, FAILED freezes the rail.
        return healths.isEmpty() || !"FAILED".equals(healths.getFirst());
    }

    public record FeedState(String lastCursor, BigDecimal lastClosingBalance, String feedHealth) { }

    public record FeedSummary(
            String rail, String currency, String lastCursor,
            BigDecimal lastClosingBalance, String feedHealth, Instant lastFetchedAt) { }

    public record ExecutionMatch(
            UUID decisionId, BigDecimal amount, String currency, String beneficiaryFingerprint) { }
}
