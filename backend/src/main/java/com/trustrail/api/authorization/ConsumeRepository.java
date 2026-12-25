package com.trustrail.api.authorization;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class ConsumeRepository {

    private final JdbcTemplate jdbcTemplate;

    public ConsumeRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public boolean reserveIdempotency(
            UUID tenantId, UUID integrationClientId, String key, String requestHash) {
        return jdbcTemplate.update("""
                INSERT INTO execution_consume_idempotency (
                    tenant_id, integration_client_id, idempotency_key, request_hash
                ) VALUES (?, ?, ?, ?)
                ON CONFLICT (tenant_id, integration_client_id, idempotency_key) DO NOTHING
                """, tenantId, integrationClientId, key, requestHash) == 1;
    }

    public Optional<ConsumeIdempotencyRecord> findIdempotencyForUpdate(
            UUID tenantId, UUID integrationClientId, String key) {
        List<ConsumeIdempotencyRecord> records = jdbcTemplate.query("""
                SELECT request_hash, authorization_request_id, consumed_at
                FROM execution_consume_idempotency
                WHERE tenant_id = ? AND integration_client_id = ? AND idempotency_key = ?
                FOR UPDATE
                """, (resultSet, rowNumber) -> {
            Timestamp consumedAt = resultSet.getTimestamp("consumed_at");
            return new ConsumeIdempotencyRecord(
                    resultSet.getString("request_hash"),
                    resultSet.getObject("authorization_request_id", UUID.class),
                    consumedAt == null ? null : consumedAt.toInstant());
        }, tenantId, integrationClientId, key);
        return records.stream().findFirst();
    }

    public Optional<TokenRecord> findTokenForUpdate(UUID tenantId, String tokenIdHash) {
        List<TokenRecord> tokens = jdbcTemplate.query("""
                SELECT id, authorization_request_id, token_id_hash, transaction_hash,
                       audience, expires_at, consumed_at, consumed_by
                FROM authorization_tokens
                WHERE tenant_id = ? AND token_id_hash = ?
                FOR UPDATE
                """, (resultSet, rowNumber) -> {
            Timestamp consumedAt = resultSet.getTimestamp("consumed_at");
            return new TokenRecord(
                    resultSet.getObject("id", UUID.class),
                    resultSet.getObject("authorization_request_id", UUID.class),
                    resultSet.getString("token_id_hash"),
                    resultSet.getString("transaction_hash"),
                    resultSet.getString("audience"),
                    resultSet.getTimestamp("expires_at").toInstant(),
                    consumedAt == null ? null : consumedAt.toInstant(),
                    resultSet.getString("consumed_by"));
        }, tenantId, tokenIdHash);
        return tokens.stream().findFirst();
    }

    public Instant markConsumed(UUID tenantId, UUID tokenId, String integrationClientId) {
        return jdbcTemplate.queryForObject("""
                UPDATE authorization_tokens
                SET consumed_at = now(), consumed_by = ?
                WHERE tenant_id = ? AND id = ? AND consumed_at IS NULL
                RETURNING consumed_at
                """, (resultSet, rowNumber) -> resultSet.getTimestamp(1).toInstant(),
                integrationClientId, tenantId, tokenId);
    }

    public void markRequestConsumed(UUID tenantId, UUID decisionId) {
        jdbcTemplate.update("""
                UPDATE authorization_requests
                SET status = 'CONSUMED'
                WHERE tenant_id = ? AND id = ? AND decision = 'ALLOW'
                """, tenantId, decisionId);
    }

    public void completeIdempotency(
            UUID tenantId,
            UUID integrationClientId,
            String key,
            UUID decisionId,
            Instant consumedAt) {
        jdbcTemplate.update("""
                UPDATE execution_consume_idempotency
                SET authorization_request_id = ?, consumed_at = ?
                WHERE tenant_id = ? AND integration_client_id = ? AND idempotency_key = ?
                """, decisionId, Timestamp.from(consumedAt), tenantId, integrationClientId, key);
    }

    public record ConsumeIdempotencyRecord(String requestHash, UUID decisionId, Instant consumedAt) { }

    public record TokenRecord(
            UUID tokenRowId,
            UUID decisionId,
            String tokenIdHash,
            String transactionHash,
            String audience,
            Instant expiresAt,
            Instant consumedAt,
            String consumedBy) { }
}
