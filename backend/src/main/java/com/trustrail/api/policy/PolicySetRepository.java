package com.trustrail.api.policy;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class PolicySetRepository {

    private final JdbcTemplate jdbcTemplate;
    private final ObjectMapper objectMapper;

    public PolicySetRepository(JdbcTemplate jdbcTemplate, ObjectMapper objectMapper) {
        this.jdbcTemplate = jdbcTemplate;
        this.objectMapper = objectMapper;
    }

    public int nextVersion(UUID tenantId, String name) {
        Integer next = jdbcTemplate.queryForObject("""
                SELECT COALESCE(MAX(version), 0) + 1
                FROM policy_sets
                WHERE tenant_id = ? AND name = ?
                """, Integer.class, tenantId, name);
        return next == null ? 1 : next;
    }

    public PolicySetRecord insert(
            UUID tenantId, String name, int version, Map<String, Object> rules, UUID createdBy) {
        return jdbcTemplate.queryForObject("""
                INSERT INTO policy_sets (tenant_id, name, version, status, rules, created_by)
                VALUES (?, ?, ?, 'DRAFT', CAST(? AS jsonb), ?)
                RETURNING id, tenant_id, name, version, status, rules, created_by, created_at
                """, this::mapRow, tenantId, name, version, writeJson(rules), createdBy);
    }

    public List<PolicySetRecord> list(UUID tenantId) {
        return jdbcTemplate.query("""
                SELECT id, tenant_id, name, version, status, rules, created_by, created_at
                FROM policy_sets
                WHERE tenant_id = ?
                ORDER BY name ASC, version DESC
                """, this::mapRow, tenantId);
    }

    public Optional<PolicySetRecord> findByIdForUpdate(UUID tenantId, UUID policyId) {
        List<PolicySetRecord> matches = jdbcTemplate.query("""
                SELECT id, tenant_id, name, version, status, rules, created_by, created_at
                FROM policy_sets
                WHERE tenant_id = ? AND id = ?
                FOR UPDATE
                """, this::mapRow, tenantId, policyId);
        return matches.stream().findFirst();
    }

    public Optional<PolicySetRecord> findActiveForTenant(UUID tenantId) {
        List<PolicySetRecord> matches = jdbcTemplate.query("""
                SELECT id, tenant_id, name, version, status, rules, created_by, created_at
                FROM policy_sets
                WHERE tenant_id = ? AND status = 'ACTIVE'
                ORDER BY created_at DESC, version DESC
                LIMIT 1
                """, this::mapRow, tenantId);
        return matches.stream().findFirst();
    }

    public void archiveActiveByName(UUID tenantId, String name) {
        jdbcTemplate.update("""
                UPDATE policy_sets
                SET status = 'ARCHIVED'
                WHERE tenant_id = ? AND name = ? AND status = 'ACTIVE'
                """, tenantId, name);
    }

    public PolicySetRecord markActive(UUID tenantId, UUID policyId) {
        return jdbcTemplate.queryForObject("""
                UPDATE policy_sets
                SET status = 'ACTIVE'
                WHERE tenant_id = ? AND id = ?
                RETURNING id, tenant_id, name, version, status, rules, created_by, created_at
                """, this::mapRow, tenantId, policyId);
    }

    private PolicySetRecord mapRow(ResultSet rs, int rowNum) throws SQLException {
        return new PolicySetRecord(
                rs.getObject("id", UUID.class),
                rs.getObject("tenant_id", UUID.class),
                rs.getString("name"),
                rs.getInt("version"),
                rs.getString("status"),
                readMap(rs.getString("rules")),
                rs.getObject("created_by", UUID.class),
                rs.getTimestamp("created_at").toInstant());
    }

    private String writeJson(Map<String, Object> rules) {
        try {
            return objectMapper.writeValueAsString(rules);
        } catch (JsonProcessingException exception) {
            throw new IllegalStateException("Could not serialize policy rules", exception);
        }
    }

    private Map<String, Object> readMap(String json) {
        try {
            return objectMapper.readValue(json, new TypeReference<>() { });
        } catch (JsonProcessingException exception) {
            throw new IllegalStateException("Could not read policy rules", exception);
        }
    }
}
