package com.trustrail.api.mandate;

import java.math.BigDecimal;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

@Repository
public class MandateRepository {

    private static final String COLUMNS = """
            id, tenant_id, mandate_key, version, revocation_epoch, agent_id, principal_user_id, action_type, status,
            max_amount, max_per_transaction, currency, supplier_scope, constraints,
            valid_from, expires_at, signed_payload, signature, signing_key_id,
            created_by, approved_by, created_at
            """;

    private final JdbcTemplate jdbcTemplate;
    private final ObjectMapper objectMapper;
    private final RowMapper<MandateRecord> rowMapper = this::mapMandate;

    public MandateRepository(JdbcTemplate jdbcTemplate, ObjectMapper objectMapper) {
        this.jdbcTemplate = jdbcTemplate;
        this.objectMapper = objectMapper;
    }

    public boolean isActiveAgent(UUID tenantId, UUID agentId) {
        Boolean active = jdbcTemplate.queryForObject("""
                SELECT EXISTS (
                    SELECT 1 FROM agents
                    WHERE tenant_id = ? AND id = ? AND status = 'ACTIVE'
                )
                """, Boolean.class, tenantId, agentId);
        return Boolean.TRUE.equals(active);
    }

    public long countActiveSuppliers(UUID tenantId, List<UUID> supplierIds) {
        return supplierIds.stream()
                .distinct()
                .filter(supplierId -> Boolean.TRUE.equals(jdbcTemplate.queryForObject("""
                        SELECT EXISTS (
                            SELECT 1 FROM suppliers
                            WHERE tenant_id = ? AND id = ? AND status = 'ACTIVE'
                        )
                        """, Boolean.class, tenantId, supplierId)))
                .count();
    }

    public MandateRecord insert(
            UUID tenantId,
            String mandateKey,
            MandateCreateRequest request,
            String supplierScopeJson,
            String constraintsJson,
            UUID actorId) {
        return jdbcTemplate.queryForObject("""
                INSERT INTO mandates (
                    tenant_id, mandate_key, agent_id, principal_user_id, action_type,
                    max_amount, max_per_transaction, currency, supplier_scope, constraints,
                    valid_from, expires_at, created_by
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, CAST(? AS jsonb), CAST(? AS jsonb), ?, ?, ?)
                RETURNING %s
                """.formatted(COLUMNS), rowMapper,
                tenantId, mandateKey, request.agentId(), actorId, request.actionType().name(),
                request.maxAmount(), request.maxPerTransaction(), request.currency(),
                supplierScopeJson, constraintsJson, Timestamp.from(request.validFrom()),
                Timestamp.from(request.expiresAt()), actorId);
    }

    public List<MandateRecord> list(UUID tenantId) {
        return jdbcTemplate.query("""
                SELECT %s FROM mandates WHERE tenant_id = ? ORDER BY created_at DESC
                """.formatted(COLUMNS), rowMapper, tenantId);
    }

    public Optional<MandateRecord> findById(UUID tenantId, UUID mandateId) {
        List<MandateRecord> mandates = jdbcTemplate.query("""
                SELECT %s FROM mandates WHERE tenant_id = ? AND id = ?
                """.formatted(COLUMNS), rowMapper, tenantId, mandateId);
        return mandates.stream().findFirst();
    }

    public Optional<MandateRecord> findByIdForUpdate(UUID tenantId, UUID mandateId) {
        List<MandateRecord> mandates = jdbcTemplate.query("""
                SELECT %s FROM mandates WHERE tenant_id = ? AND id = ? FOR UPDATE
                """.formatted(COLUMNS), rowMapper, tenantId, mandateId);
        return mandates.stream().findFirst();
    }

    public long tenantRevocationEpoch(UUID tenantId) {
        Long epoch = jdbcTemplate.queryForObject(
                "SELECT revocation_epoch FROM tenants WHERE id = ?", Long.class, tenantId);
        return epoch == null || epoch <= 0 ? 1L : epoch;
    }

    public MandateRecord updateStatus(UUID tenantId, UUID mandateId, String status) {
        if ("REVOKED".equals(status)) {
            // F-27: Bump only the revoked mandate's epoch so unrelated active mandates survive.
            jdbcTemplate.update("""
                    UPDATE mandates
                    SET status = ?, revocation_epoch = revocation_epoch + 1
                    WHERE tenant_id = ? AND id = ?
                    """, status, tenantId, mandateId);
        } else {
            jdbcTemplate.update("UPDATE mandates SET status = ? WHERE tenant_id = ? AND id = ?",
                    status, tenantId, mandateId);
        }
        return findByIdForUpdate(tenantId, mandateId)
                .orElseThrow(() -> new IllegalStateException("Mandate disappeared during a locked update"));
    }

    public MandateRecord activate(
            UUID tenantId,
            UUID mandateId,
            UUID approverId,
            String signedPayloadJson,
            String assertionJson,
            String credentialId) {
        jdbcTemplate.update("""
                UPDATE mandates
                SET status = 'ACTIVE', approved_by = ?, signed_payload = CAST(? AS jsonb),
                    signature = ?, signing_key_id = ?
                WHERE tenant_id = ? AND id = ?
                """, approverId, signedPayloadJson, assertionJson, credentialId, tenantId, mandateId);
        return findByIdForUpdate(tenantId, mandateId)
                .orElseThrow(() -> new IllegalStateException("Mandate disappeared during a locked update"));
    }

    private MandateRecord mapMandate(ResultSet resultSet, int rowNumber) throws SQLException {
        try {
            JsonNode constraints = objectMapper.readTree(resultSet.getString("constraints"));
            JsonNode supplierScope = objectMapper.readTree(resultSet.getString("supplier_scope"));
            JsonNode signedPayload = resultSet.getString("signed_payload") == null
                    ? null
                    : objectMapper.readTree(resultSet.getString("signed_payload"));
            Timestamp expiresAt = resultSet.getTimestamp("expires_at");
            BigDecimal approvalThreshold = constraints.hasNonNull("humanApprovalAbove")
                    ? constraints.get("humanApprovalAbove").decimalValue()
                    : null;
            return new MandateRecord(
                    resultSet.getObject("id", UUID.class),
                    resultSet.getObject("tenant_id", UUID.class),
                    resultSet.getString("mandate_key"),
                    resultSet.getInt("version"),
                    resultSet.getLong("revocation_epoch"),
                    resultSet.getObject("agent_id", UUID.class),
                    resultSet.getObject("principal_user_id", UUID.class),
                    MandateActionType.valueOf(resultSet.getString("action_type")),
                    resultSet.getString("status"),
                    resultSet.getBigDecimal("max_amount"),
                    resultSet.getBigDecimal("max_per_transaction"),
                    resultSet.getString("currency").trim(),
                    objectMapper.convertValue(supplierScope.get("allowedSupplierIds"), new TypeReference<List<UUID>>() { }),
                    approvalThreshold,
                    resultSet.getTimestamp("valid_from").toInstant(),
                    expiresAt.toInstant(),
                    signedPayload == null ? null : objectMapper.writeValueAsString(signedPayload),
                    resultSet.getString("signature"),
                    resultSet.getString("signing_key_id"),
                    resultSet.getObject("created_by", UUID.class),
                    resultSet.getObject("approved_by", UUID.class),
                    resultSet.getTimestamp("created_at").toInstant());
        } catch (JsonProcessingException exception) {
            throw new SQLException("Could not parse stored mandate JSON", exception);
        }
    }
}
