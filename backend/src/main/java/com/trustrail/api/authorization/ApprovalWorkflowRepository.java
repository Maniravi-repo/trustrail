package com.trustrail.api.authorization;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class ApprovalWorkflowRepository {

    private final JdbcTemplate jdbcTemplate;
    private final ObjectMapper objectMapper;

    public ApprovalWorkflowRepository(JdbcTemplate jdbcTemplate, ObjectMapper objectMapper) {
        this.jdbcTemplate = jdbcTemplate;
        this.objectMapper = objectMapper;
    }

    public Optional<ApprovalRecord> findForUpdate(UUID tenantId, UUID approvalId) {
        return find(tenantId, approvalId, true);
    }

    public Optional<ApprovalRecord> findById(UUID tenantId, UUID approvalId) {
        return find(tenantId, approvalId, false);
    }

    public List<ApprovalRecord> listPending(UUID tenantId, int limit) {
        String query = """
                SELECT ap.id, ap.tenant_id, ap.authorization_request_id, ap.assigned_approver_id,
                       ap.status AS approval_status, ap.challenge_reference, ap.transaction_hash AS approval_hash,
                       ap.expires_at AS approval_expires_at, ar.requested_by, ar.agent_id, ar.mandate_id,
                       ar.integration_id, ar.supplier_id, s.name AS supplier_name,
                       ar.supplier_bank_account_id, ba.masked_account,
                       ar.invoice_reference,
                       ar.action_payload -> 'action' ->> 'type' AS action_type, ar.amount,
                       ar.currency, ar.decision, ar.transaction_hash
                FROM approval_requests ap
                JOIN authorization_requests ar
                  ON ar.tenant_id = ap.tenant_id AND ar.id = ap.authorization_request_id
                JOIN suppliers s
                  ON s.tenant_id = ar.tenant_id AND s.id = ar.supplier_id
                JOIN supplier_bank_accounts ba
                  ON ba.tenant_id = ar.tenant_id AND ba.id = ar.supplier_bank_account_id
                WHERE ap.tenant_id = ?
                  AND ap.status = 'PENDING'
                  AND ap.expires_at > now()
                ORDER BY ap.created_at ASC
                LIMIT ?
                """;
        return jdbcTemplate.query(query, this::mapApprovalRecord, tenantId, limit);
    }

    private Optional<ApprovalRecord> find(UUID tenantId, UUID approvalId, boolean lock) {
        String query = """
                SELECT ap.id, ap.tenant_id, ap.authorization_request_id, ap.assigned_approver_id,
                       ap.status AS approval_status, ap.challenge_reference, ap.transaction_hash AS approval_hash,
                       ap.expires_at AS approval_expires_at, ar.requested_by, ar.agent_id, ar.mandate_id,
                       ar.integration_id, ar.supplier_id, s.name AS supplier_name,
                       ar.supplier_bank_account_id, ba.masked_account,
                       ar.invoice_reference,
                       ar.action_payload -> 'action' ->> 'type' AS action_type, ar.amount,
                       ar.currency, ar.decision, ar.transaction_hash
                FROM approval_requests ap
                JOIN authorization_requests ar
                  ON ar.tenant_id = ap.tenant_id AND ar.id = ap.authorization_request_id
                JOIN suppliers s
                  ON s.tenant_id = ar.tenant_id AND s.id = ar.supplier_id
                JOIN supplier_bank_accounts ba
                  ON ba.tenant_id = ar.tenant_id AND ba.id = ar.supplier_bank_account_id
                WHERE ap.tenant_id = ? AND ap.id = ?
                """ + (lock ? " FOR UPDATE OF ap, ar" : "");
        List<ApprovalRecord> records = jdbcTemplate.query(query, this::mapApprovalRecord, tenantId, approvalId);
        return records.stream().findFirst();
    }

    private ApprovalRecord mapApprovalRecord(java.sql.ResultSet resultSet, int rowNumber) throws java.sql.SQLException {
        return new ApprovalRecord(
                resultSet.getObject("id", UUID.class),
                resultSet.getObject("tenant_id", UUID.class),
                resultSet.getObject("authorization_request_id", UUID.class),
                resultSet.getObject("assigned_approver_id", UUID.class),
                resultSet.getString("approval_status"),
                resultSet.getString("challenge_reference"),
                resultSet.getString("approval_hash"),
                resultSet.getTimestamp("approval_expires_at").toInstant(),
                resultSet.getObject("requested_by", UUID.class),
                resultSet.getObject("agent_id", UUID.class),
                resultSet.getObject("mandate_id", UUID.class),
                resultSet.getString("integration_id"),
                resultSet.getObject("supplier_id", UUID.class),
                resultSet.getString("supplier_name"),
                resultSet.getObject("supplier_bank_account_id", UUID.class),
                resultSet.getString("masked_account"),
                resultSet.getString("invoice_reference"),
                resultSet.getString("action_type"),
                resultSet.getBigDecimal("amount"),
                resultSet.getString("currency").trim(),
                resultSet.getString("decision"),
                resultSet.getString("transaction_hash"));
    }

    public void assignApproverAndChallenge(UUID tenantId, UUID approvalId, UUID userId, UUID challengeId) {
        jdbcTemplate.update("""
                UPDATE approval_requests
                SET assigned_approver_id = ?, challenge_reference = ?
                WHERE tenant_id = ? AND id = ? AND status = 'PENDING'
                """, userId, challengeId.toString(), tenantId, approvalId);
    }

    public void markDecision(UUID tenantId, UUID approvalId, String status, UUID approverId) {
        jdbcTemplate.update("""
                UPDATE approval_requests
                SET status = ?, assigned_approver_id = ?, decided_at = now()
                WHERE tenant_id = ? AND id = ? AND status = 'PENDING'
                """, status, approverId, tenantId, approvalId);
    }

    public void updateAuthorizationOutcome(
            UUID tenantId, UUID decisionId, String decision, List<String> reasonCodes, String requestStatus) {
        try {
            String reasonJson = objectMapper.writeValueAsString(reasonCodes);
            jdbcTemplate.update("""
                    UPDATE authorization_requests
                    SET decision = ?, reason_codes = CAST(? AS jsonb), status = ?
                    WHERE tenant_id = ? AND id = ?
                    """, decision, reasonJson, requestStatus, tenantId, decisionId);
        } catch (JsonProcessingException exception) {
            throw new IllegalStateException("Could not serialize approval result", exception);
        }
    }

    public record ApprovalRecord(
            UUID id,
            UUID tenantId,
            UUID authorizationRequestId,
            UUID assignedApproverId,
            String status,
            String challengeReference,
            String transactionHash,
            Instant expiresAt,
            UUID requestedBy,
            UUID agentId,
            UUID mandateId,
            String integrationId,
            UUID supplierId,
            String supplierName,
            UUID bankAccountId,
            String maskedAccount,
            String invoiceReference,
            String actionType,
            java.math.BigDecimal amount,
            String currency,
            String currentDecision,
            String requestTransactionHash) { }
}
