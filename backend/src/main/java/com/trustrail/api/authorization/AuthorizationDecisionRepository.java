package com.trustrail.api.authorization;

import java.math.BigDecimal;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.trustrail.api.supplier.BankAccountRecord;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class AuthorizationDecisionRepository {

    private final JdbcTemplate jdbcTemplate;
    private final ObjectMapper objectMapper;

    public AuthorizationDecisionRepository(JdbcTemplate jdbcTemplate, ObjectMapper objectMapper) {
        this.jdbcTemplate = jdbcTemplate;
        this.objectMapper = objectMapper;
    }

    public boolean reserveIdempotency(UUID tenantId, String key, String requestHash) {
        return jdbcTemplate.update("""
                INSERT INTO authorization_idempotency (tenant_id, idempotency_key, request_hash)
                VALUES (?, ?, ?)
                ON CONFLICT (tenant_id, idempotency_key) DO NOTHING
                """, tenantId, key, requestHash) == 1;
    }

    public Optional<IdempotencyRecord> findIdempotencyForUpdate(UUID tenantId, String key) {
        List<IdempotencyRecord> records = jdbcTemplate.query("""
                SELECT request_hash, authorization_request_id
                FROM authorization_idempotency
                WHERE tenant_id = ? AND idempotency_key = ?
                FOR UPDATE
                """, (resultSet, rowNumber) -> new IdempotencyRecord(
                resultSet.getString("request_hash"),
                resultSet.getObject("authorization_request_id", UUID.class)), tenantId, key);
        return records.stream().findFirst();
    }

    public boolean isActiveAgent(UUID tenantId, UUID agentId) {
        List<String> statuses = jdbcTemplate.query("""
                SELECT status FROM agents WHERE tenant_id = ? AND id = ? FOR SHARE
                """, (resultSet, rowNumber) -> resultSet.getString("status"), tenantId, agentId);
        return statuses.stream().anyMatch("ACTIVE"::equals);
    }

    public Optional<BankAccountRecord> findAccount(UUID tenantId, UUID bankAccountId) {
        List<BankAccountRecord> accounts = jdbcTemplate.query("""
                SELECT ba.id, ba.tenant_id, ba.supplier_id, ba.account_fingerprint,
                       ba.fingerprint_key_id, ba.fingerprint_algorithm, ba.account_version,
                       ba.masked_account, ba.bank_country, ba.currency, ba.verification_status,
                       ba.created_by, ba.verified_by, ba.verified_at, ba.activates_at,
                       ba.status, ba.created_at
                FROM supplier_bank_accounts ba
                WHERE ba.tenant_id = ? AND ba.id = ?
                FOR UPDATE
                """, (resultSet, rowNumber) -> {
            Timestamp verifiedAt = resultSet.getTimestamp("verified_at");
            Timestamp activatesAt = resultSet.getTimestamp("activates_at");
            return new BankAccountRecord(
                    resultSet.getObject("id", UUID.class),
                    resultSet.getObject("tenant_id", UUID.class),
                    resultSet.getObject("supplier_id", UUID.class),
                    resultSet.getString("account_fingerprint"),
                    resultSet.getString("fingerprint_key_id"),
                    resultSet.getString("fingerprint_algorithm"),
                    resultSet.getInt("account_version"),
                    resultSet.getString("masked_account"),
                    resultSet.getString("bank_country").trim(),
                    resultSet.getString("currency").trim(),
                    resultSet.getString("verification_status"),
                    resultSet.getObject("created_by", UUID.class),
                    resultSet.getObject("verified_by", UUID.class),
                    verifiedAt == null ? null : verifiedAt.toInstant(),
                    activatesAt == null ? null : activatesAt.toInstant(),
                    resultSet.getString("status"),
                    resultSet.getTimestamp("created_at").toInstant());
        }, tenantId, bankAccountId);
        return accounts.stream().findFirst();
    }

    public boolean lockAndCheckActiveSupplier(UUID tenantId, UUID supplierId) {
        List<String> statuses = jdbcTemplate.query("""
                SELECT status FROM suppliers WHERE tenant_id = ? AND id = ? FOR UPDATE
                """, (resultSet, rowNumber) -> resultSet.getString("status"), tenantId, supplierId);
        return statuses.stream().anyMatch("ACTIVE"::equals);
    }

    public BigDecimal supplierRollingSpent(
            UUID tenantId, UUID supplierId, String currency, Instant windowStart) {
        BigDecimal total = jdbcTemplate.queryForObject("""
                SELECT COALESCE(SUM(ar.amount), 0)
                FROM authorization_requests ar
                WHERE ar.tenant_id = ?
                  AND ar.supplier_id = ?
                  AND ar.currency = ?
                  AND ar.created_at >= ?
                  AND ar.decision = 'ALLOW'
                  AND (
                    ar.status IN ('CONSUMED', 'EXECUTED')
                    OR (
                      ar.status = 'AUTHORIZED'
                      AND EXISTS (
                        SELECT 1
                        FROM authorization_tokens t
                        WHERE t.tenant_id = ar.tenant_id
                          AND t.authorization_request_id = ar.id
                          AND t.consumed_at IS NULL
                          AND t.expires_at > now()
                      )
                    )
                  )
                """, BigDecimal.class, tenantId, supplierId, currency, Timestamp.from(windowStart));
        return total == null ? BigDecimal.ZERO : total;
    }

    public boolean hasDuplicateNormalizedInvoice(
            UUID tenantId, UUID supplierId, String normalizedInvoiceRef) {
        Boolean exists = jdbcTemplate.queryForObject("""
                SELECT EXISTS (
                  SELECT 1
                  FROM authorization_requests ar
                  WHERE ar.tenant_id = ?
                    AND ar.supplier_id = ?
                    AND ar.normalized_invoice_ref = ?
                    AND ar.decision = 'ALLOW'
                    AND (
                      ar.status IN ('CONSUMED', 'EXECUTED')
                      OR (
                        ar.status = 'AUTHORIZED'
                        AND EXISTS (
                          SELECT 1
                          FROM authorization_tokens t
                          WHERE t.tenant_id = ar.tenant_id
                            AND t.authorization_request_id = ar.id
                            AND t.consumed_at IS NULL
                            AND t.expires_at > now()
                        )
                      )
                    )
                )
                """, Boolean.class, tenantId, supplierId, normalizedInvoiceRef);
        return Boolean.TRUE.equals(exists);
    }

    public boolean isIntegrationUnknownCircuitOpen(
            UUID tenantId, String integrationId, Instant windowStart, int minSamples, double maxUnknownRatio) {
        return Boolean.TRUE.equals(jdbcTemplate.query("""
                SELECT COUNT(*) AS total_count,
                       COUNT(*) FILTER (WHERE er.execution_status = 'UNKNOWN') AS unknown_count
                FROM execution_receipts er
                JOIN authorization_requests ar
                  ON ar.tenant_id = er.tenant_id AND ar.id = er.authorization_request_id
                WHERE er.tenant_id = ?
                  AND ar.integration_id = ?
                  AND er.received_at >= ?
                """, rs -> {
            if (!rs.next()) {
                return false;
            }
            long total = rs.getLong("total_count");
            long unknown = rs.getLong("unknown_count");
            return total >= minSamples && ((double) unknown / (double) total) >= maxUnknownRatio;
        }, tenantId, integrationId, Timestamp.from(windowStart)));
    }

    public boolean isActiveSupplier(UUID tenantId, UUID supplierId) {
        List<String> statuses = jdbcTemplate.query("""
                SELECT status FROM suppliers WHERE tenant_id = ? AND id = ? FOR SHARE
                """, (resultSet, rowNumber) -> resultSet.getString("status"), tenantId, supplierId);
        return statuses.stream().anyMatch("ACTIVE"::equals);
    }

    public boolean isActiveIntegration(UUID tenantId, String integrationId) {
        List<String> statuses = jdbcTemplate.query("""
                SELECT status FROM integration_clients
                WHERE tenant_id = ? AND client_id = ? FOR SHARE
                """, (resultSet, rowNumber) -> resultSet.getString("status"), tenantId, integrationId);
        return statuses.stream().anyMatch("ACTIVE"::equals);
    }

    public BigDecimal totalAllowedAmount(UUID tenantId, UUID mandateId) {
        BigDecimal total = jdbcTemplate.queryForObject("""
                SELECT COALESCE(SUM(ar.amount), 0)
                FROM authorization_requests ar
                WHERE ar.tenant_id = ?
                  AND ar.mandate_id = ?
                  AND ar.decision = 'ALLOW'
                  AND (
                    ar.status IN ('CONSUMED', 'EXECUTED')
                    OR (
                      ar.status = 'AUTHORIZED'
                      AND EXISTS (
                        SELECT 1
                        FROM authorization_tokens t
                        WHERE t.tenant_id = ar.tenant_id
                          AND t.authorization_request_id = ar.id
                          AND t.consumed_at IS NULL
                          AND t.expires_at > now()
                      )
                    )
                  )
                """, BigDecimal.class, tenantId, mandateId);
        return total == null ? BigDecimal.ZERO : total;
    }

    public UUID insertDecision(
            UUID tenantId,
            UUID requestedBy,
            String idempotencyKey,
            String requestHash,
            String transactionHash,
            AuthorizationEvaluationRequest request,
            String normalizedInvoiceRef,
            String actionPayloadJson,
            String decision,
            List<String> reasonCodes,
            UUID policySetId,
            int policyVersion,
            Instant issuedAt) {
        String requestKey = "authorization_" + UUID.randomUUID().toString().replace("-", "");
        UUID decisionId = jdbcTemplate.queryForObject("""
                INSERT INTO authorization_requests (
                    tenant_id, request_key, idempotency_key, request_hash, agent_id, mandate_id,
                    integration_id, requested_by,
                    supplier_id, supplier_bank_account_id, invoice_reference, normalized_invoice_ref,
                    amount, currency,
                    transaction_hash, action_payload, decision, reason_codes, status,
                    policy_set_id, policy_version, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CAST(? AS jsonb), ?, CAST(? AS jsonb), ?, ?, ?, ?)
                RETURNING id
                """, UUID.class,
                tenantId, requestKey, idempotencyKey, requestHash, request.agentId(), request.mandateId(),
                request.integrationId(), requestedBy,
                request.action().supplierId(), request.action().bankAccountId(),
                request.action().invoiceReference(), normalizedInvoiceRef,
                request.action().amount(), request.action().currency(), transactionHash, actionPayloadJson,
                decision, writeJson(reasonCodes), decision.equals("ALLOW") ? "AUTHORIZED" : decision,
                policySetId, policyVersion, Timestamp.from(issuedAt));
        jdbcTemplate.update("""
                UPDATE authorization_idempotency
                SET authorization_request_id = ?
                WHERE tenant_id = ? AND idempotency_key = ? AND request_hash = ?
                """, decisionId, tenantId, idempotencyKey, requestHash);
        return decisionId;
    }

    public UUID insertApprovalRequest(UUID tenantId, UUID decisionId, String transactionHash, Instant expiresAt) {
        UUID challengeReference = UUID.randomUUID();
        return jdbcTemplate.queryForObject("""
                INSERT INTO approval_requests (
                    tenant_id, authorization_request_id, requested_approver_role,
                    challenge_reference, transaction_hash, expires_at
                ) VALUES (?, ?, 'FINANCE', ?, ?, ?)
                RETURNING id
                """, UUID.class, tenantId, decisionId, challengeReference.toString(), transactionHash,
                Timestamp.from(expiresAt));
    }

    public void insertToken(
            UUID tenantId,
            UUID decisionId,
            String tokenIdHash,
            String transactionHash,
            String audience,
            Instant expiresAt) {
        jdbcTemplate.update("""
                INSERT INTO authorization_tokens (
                    tenant_id, authorization_request_id, token_id_hash, transaction_hash, audience, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """, tenantId, decisionId, tokenIdHash, transactionHash, audience, Timestamp.from(expiresAt));
    }

    public void insertReceipt(
            UUID tenantId,
            UUID receiptId,
            UUID decisionId,
            String decision,
            String transactionHash,
            String mandateHash,
            int policyVersion,
            String payloadJson,
            String signature,
            String keyId,
            Instant issuedAt,
            Instant expiresAt) {
        jdbcTemplate.update("""
                INSERT INTO decision_receipts (
                    id, tenant_id, authorization_request_id, decision, transaction_hash, mandate_hash,
                    policy_version, receipt_payload, signature, key_id, issued_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, CAST(? AS jsonb), ?, ?, ?, ?)
                """, receiptId, tenantId, decisionId, decision, transactionHash, mandateHash,
                policyVersion, payloadJson, signature, keyId, Timestamp.from(issuedAt), Timestamp.from(expiresAt));
    }

    public long tenantRevocationEpoch(UUID tenantId) {
        Long epoch = jdbcTemplate.queryForObject(
                "SELECT revocation_epoch FROM tenants WHERE id = ?", Long.class, tenantId);
        return epoch == null ? 1L : epoch;
    }

    public boolean isRailFeedHealthy(UUID tenantId, String rail) {
        List<String> healths = jdbcTemplate.query("""
                SELECT feed_health FROM reconciliation_feeds
                WHERE tenant_id = ? AND rail = ?
                """, (rs, n) -> rs.getString("feed_health"), tenantId, rail);
        return healths.isEmpty() || !"FAILED".equals(healths.getFirst());
    }

    public Optional<StoredDecision> findDecision(UUID tenantId, UUID decisionId) {
        List<StoredDecision> decisions = jdbcTemplate.query("""
                SELECT ar.id, ar.tenant_id, ar.agent_id, ar.mandate_id, ar.integration_id, ar.decision, ar.reason_codes,
                       ar.transaction_hash, ar.action_payload, dr.issued_at,
                       dr.id AS receipt_id, dr.receipt_payload, dr.signature, dr.key_id, dr.expires_at,
                       ap.id AS approval_request_id
                FROM authorization_requests ar
                JOIN decision_receipts dr
                  ON dr.tenant_id = ar.tenant_id AND dr.authorization_request_id = ar.id
                LEFT JOIN approval_requests ap
                  ON ap.tenant_id = ar.tenant_id AND ap.authorization_request_id = ar.id
                WHERE ar.tenant_id = ? AND ar.id = ?
                ORDER BY dr.issued_at DESC, ap.created_at DESC NULLS LAST
                LIMIT 1
                """, (resultSet, rowNumber) -> new StoredDecision(
                resultSet.getObject("id", UUID.class),
                resultSet.getObject("tenant_id", UUID.class),
                resultSet.getObject("agent_id", UUID.class),
                resultSet.getObject("mandate_id", UUID.class),
                resultSet.getString("integration_id"),
                resultSet.getString("decision"),
                readStrings(resultSet.getString("reason_codes")),
                resultSet.getString("transaction_hash"),
                resultSet.getString("action_payload"),
                resultSet.getTimestamp("issued_at").toInstant(),
                resultSet.getObject("receipt_id", UUID.class),
                readMap(resultSet.getString("receipt_payload")),
                resultSet.getString("signature"),
                resultSet.getString("key_id"),
                resultSet.getTimestamp("expires_at").toInstant(),
                resultSet.getObject("approval_request_id", UUID.class)), tenantId, decisionId);
        return decisions.stream().findFirst();
    }

    private String writeJson(Object value) {
        try {
            return objectMapper.writeValueAsString(value);
        } catch (JsonProcessingException exception) {
            throw new IllegalStateException("Could not serialize authorization evidence", exception);
        }
    }

    private List<String> readStrings(String value) {
        try {
            return objectMapper.readValue(value, new TypeReference<>() { });
        } catch (JsonProcessingException exception) {
            throw new IllegalStateException("Could not read authorization reason codes", exception);
        }
    }

    private java.util.Map<String, Object> readMap(String value) {
        try {
            return objectMapper.readValue(value, new TypeReference<>() { });
        } catch (JsonProcessingException exception) {
            throw new IllegalStateException("Could not read authorization receipt", exception);
        }
    }

    public record IdempotencyRecord(String requestHash, UUID authorizationRequestId) { }

    public record StoredDecision(
            UUID id,
            UUID tenantId,
            UUID agentId,
            UUID mandateId,
            String integrationId,
            String decision,
            List<String> reasonCodes,
            String transactionHash,
            String actionPayloadJson,
            Instant issuedAt,
            UUID receiptId,
            java.util.Map<String, Object> receiptPayload,
            String receiptSignature,
            String keyId,
            Instant expiresAt,
            UUID approvalRequestId) { }
}
