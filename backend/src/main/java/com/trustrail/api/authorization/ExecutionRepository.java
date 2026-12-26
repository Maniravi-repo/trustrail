package com.trustrail.api.authorization;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class ExecutionRepository {

    private final JdbcTemplate jdbcTemplate;
    private final ObjectMapper objectMapper;

    public ExecutionRepository(JdbcTemplate jdbcTemplate, ObjectMapper objectMapper) {
        this.jdbcTemplate = jdbcTemplate;
        this.objectMapper = objectMapper;
    }

    public boolean isConsumedBy(UUID tenantId, UUID decisionId, String clientId) {
        Boolean consumed = jdbcTemplate.queryForObject("""
                SELECT EXISTS (
                  SELECT 1 FROM authorization_tokens t
                  JOIN authorization_requests ar
                    ON ar.tenant_id = t.tenant_id AND ar.id = t.authorization_request_id
                  WHERE t.tenant_id = ? AND t.authorization_request_id = ?
                    AND t.audience = ? AND t.consumed_by = ? AND t.consumed_at IS NOT NULL
                    AND ar.decision = 'ALLOW' AND ar.status = 'CONSUMED'
                )
                """, Boolean.class, tenantId, decisionId, clientId, clientId);
        return Boolean.TRUE.equals(consumed);
    }

    public boolean reserveIdempotency(UUID tenantId, UUID integrationClientId, String key, String requestHash) {
        return jdbcTemplate.update("""
                INSERT INTO execution_confirm_idempotency (
                    tenant_id, integration_client_id, idempotency_key, request_hash
                ) VALUES (?, ?, ?, ?)
                ON CONFLICT (tenant_id, integration_client_id, idempotency_key) DO NOTHING
                """, tenantId, integrationClientId, key, requestHash) == 1;
    }

    public Optional<ConfirmationIdempotencyRecord> findIdempotencyForUpdate(
            UUID tenantId, UUID integrationClientId, String key) {
        List<ConfirmationIdempotencyRecord> records = jdbcTemplate.query("""
                SELECT request_hash, execution_receipt_id
                FROM execution_confirm_idempotency
                WHERE tenant_id = ? AND integration_client_id = ? AND idempotency_key = ?
                FOR UPDATE
                """, (resultSet, rowNumber) -> new ConfirmationIdempotencyRecord(
                resultSet.getString("request_hash"),
                resultSet.getObject("execution_receipt_id", UUID.class)), tenantId, integrationClientId, key);
        return records.stream().findFirst();
    }

    public UUID insert(
            UUID tenantId, UUID decisionId, UUID decisionReceiptId,
            String executionReference, String status, String evidenceJson) {
        return jdbcTemplate.queryForObject("""
                INSERT INTO execution_receipts (
                    tenant_id, authorization_request_id, decision_receipt_id,
                    execution_reference, execution_status, execution_evidence
                ) VALUES (?, ?, ?, ?, ?, CAST(? AS jsonb))
                RETURNING id
                """, UUID.class, tenantId, decisionId, decisionReceiptId,
                executionReference, status, evidenceJson);
    }

    public void updateRequestStatus(UUID tenantId, UUID decisionId, String executionStatus) {
        // F-15: Only SUCCEEDED transitions CONSUMED -> EXECUTED. A self-reported FAILED claim
        // does NOT automatically release the spending reservation or duplicate-invoice lock
        // until confirmed by independent bank reconciliation or dual-control passkey resolution.
        if ("SUCCEEDED".equals(executionStatus)) {
            jdbcTemplate.update("""
                    UPDATE authorization_requests
                    SET status = 'EXECUTED'
                    WHERE tenant_id = ? AND id = ? AND decision = 'ALLOW' AND status = 'CONSUMED'
                    """, tenantId, decisionId);
        }
    }

    public void completeIdempotency(
            UUID tenantId, UUID integrationClientId, String key, UUID executionReceiptId) {
        jdbcTemplate.update("""
                UPDATE execution_confirm_idempotency
                SET execution_receipt_id = ?
                WHERE tenant_id = ? AND integration_client_id = ? AND idempotency_key = ?
                """, executionReceiptId, tenantId, integrationClientId, key);
    }

    public Optional<UUID> findUnknownReceiptIdForUpdate(UUID tenantId, UUID decisionId, String executionReference) {
        List<UUID> ids = jdbcTemplate.query("""
                SELECT id FROM execution_receipts
                WHERE tenant_id = ? AND authorization_request_id = ?
                  AND execution_reference = ? AND execution_status = 'UNKNOWN'
                FOR UPDATE
                """, (rs, n) -> rs.getObject("id", UUID.class), tenantId, decisionId, executionReference);
        return ids.stream().findFirst();
    }

    public void transitionUnknownStatus(UUID tenantId, UUID receiptId, String newStatus, String evidenceJson) {
        jdbcTemplate.update("""
                UPDATE execution_receipts
                SET execution_status = ?, execution_evidence = CAST(? AS jsonb)
                WHERE tenant_id = ? AND id = ? AND execution_status = 'UNKNOWN'
                """, newStatus, evidenceJson, tenantId, receiptId);
    }

    public Optional<ExecutionReceiptResponse> find(UUID tenantId, UUID receiptId) {
        List<ExecutionReceiptResponse> receipts = jdbcTemplate.query("""
                SELECT id, authorization_request_id, execution_reference,
                       execution_status, execution_evidence, received_at
                FROM execution_receipts
                WHERE tenant_id = ? AND id = ?
                """, (resultSet, rowNumber) -> new ExecutionReceiptResponse(
                resultSet.getObject("id", UUID.class),
                resultSet.getObject("authorization_request_id", UUID.class),
                resultSet.getString("execution_reference"),
                resultSet.getString("execution_status"),
                readJson(resultSet.getString("execution_evidence")),
                resultSet.getTimestamp("received_at").toInstant()), tenantId, receiptId);
        return receipts.stream().findFirst();
    }

    private JsonNode readJson(String value) {
        try {
            return objectMapper.readTree(value);
        } catch (Exception exception) {
            throw new IllegalStateException("Could not read execution evidence", exception);
        }
    }

    public record ConfirmationIdempotencyRecord(String requestHash, UUID executionReceiptId) { }
}
