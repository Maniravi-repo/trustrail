package com.trustrail.api.mandate;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class MandateIdempotencyRepository {

    private final JdbcTemplate jdbcTemplate;

    public MandateIdempotencyRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public boolean reserve(UUID tenantId, String key, String requestHash) {
        return jdbcTemplate.update("""
                INSERT INTO mandate_idempotency (tenant_id, idempotency_key, request_hash)
                VALUES (?, ?, ?)
                ON CONFLICT (tenant_id, idempotency_key) DO NOTHING
                """, tenantId, key, requestHash) == 1;
    }

    public Optional<MandateIdempotencyRecord> findForUpdate(UUID tenantId, String key) {
        List<MandateIdempotencyRecord> records = jdbcTemplate.query("""
                SELECT request_hash, mandate_id
                FROM mandate_idempotency
                WHERE tenant_id = ? AND idempotency_key = ?
                FOR UPDATE
                """, (resultSet, rowNumber) -> new MandateIdempotencyRecord(
                resultSet.getString("request_hash"), resultSet.getObject("mandate_id", UUID.class)), tenantId, key);
        return records.stream().findFirst();
    }

    public void linkMandate(UUID tenantId, String key, UUID mandateId) {
        jdbcTemplate.update("""
                UPDATE mandate_idempotency
                SET mandate_id = ?
                WHERE tenant_id = ? AND idempotency_key = ?
                """, mandateId, tenantId, key);
    }
}
