package com.trustrail.api.authorization;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class ReceiptRepository {

    private final JdbcTemplate jdbcTemplate;
    private final ObjectMapper objectMapper;

    public ReceiptRepository(JdbcTemplate jdbcTemplate, ObjectMapper objectMapper) {
        this.jdbcTemplate = jdbcTemplate;
        this.objectMapper = objectMapper;
    }

    public Optional<ReceiptRecord> find(UUID tenantId, UUID receiptId) {
        List<ReceiptRecord> receipts = jdbcTemplate.query("""
                SELECT id, tenant_id, authorization_request_id, decision, transaction_hash,
                       receipt_payload, signature, key_id
                FROM decision_receipts
                WHERE tenant_id = ? AND id = ?
                """, (resultSet, rowNumber) -> new ReceiptRecord(
                resultSet.getObject("id", UUID.class),
                resultSet.getObject("tenant_id", UUID.class),
                resultSet.getObject("authorization_request_id", UUID.class),
                resultSet.getString("decision"),
                resultSet.getString("transaction_hash"),
                new DecisionReceipt(resultSet.getObject("id", UUID.class),
                        readPayload(resultSet.getString("receipt_payload")),
                        resultSet.getString("signature"), resultSet.getString("key_id"))), tenantId, receiptId);
        return receipts.stream().findFirst();
    }

    private java.util.Map<String, Object> readPayload(String value) {
        try {
            return objectMapper.readValue(value, new TypeReference<>() { });
        } catch (JsonProcessingException exception) {
            throw new IllegalStateException("Could not read receipt payload", exception);
        }
    }

    public record ReceiptRecord(
            UUID id, UUID tenantId, UUID decisionId, String decision,
            String transactionHash, DecisionReceipt receipt) { }
}
