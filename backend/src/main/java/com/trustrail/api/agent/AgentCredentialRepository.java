package com.trustrail.api.agent;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class AgentCredentialRepository {

    private final JdbcTemplate jdbcTemplate;

    public AgentCredentialRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public AgentCredentialRecord insert(
            UUID tenantId, UUID agentId, String credentialType, String keyId,
            String publicKeyX509Base64, Instant expiresAt) {
        return jdbcTemplate.queryForObject("""
                INSERT INTO agent_credentials (
                    tenant_id, agent_id, credential_type, key_id, public_key_reference, status, expires_at
                ) VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?)
                RETURNING id, tenant_id, agent_id, credential_type, key_id, public_key_reference,
                          status, expires_at, created_at
                """, this::mapRow, tenantId, agentId, credentialType, keyId, publicKeyX509Base64,
                expiresAt == null ? null : Timestamp.from(expiresAt));
    }

    public List<AgentCredentialRecord> listByAgent(UUID tenantId, UUID agentId) {
        return jdbcTemplate.query("""
                SELECT id, tenant_id, agent_id, credential_type, key_id, public_key_reference,
                       status, expires_at, created_at
                FROM agent_credentials
                WHERE tenant_id = ? AND agent_id = ?
                ORDER BY created_at DESC
                """, this::mapRow, tenantId, agentId);
    }

    public Optional<AgentCredentialRecord> findActiveByKeyId(UUID tenantId, UUID agentId, String keyId) {
        List<AgentCredentialRecord> matches = jdbcTemplate.query("""
                SELECT id, tenant_id, agent_id, credential_type, key_id, public_key_reference,
                       status, expires_at, created_at
                FROM agent_credentials
                WHERE tenant_id = ? AND agent_id = ? AND key_id = ? AND status = 'ACTIVE'
                  AND (expires_at IS NULL OR expires_at > now())
                LIMIT 1
                """, this::mapRow, tenantId, agentId, keyId);
        return matches.stream().findFirst();
    }

    public void markActiveRotated(UUID tenantId, UUID agentId) {
        jdbcTemplate.update("""
                UPDATE agent_credentials
                SET status = 'ROTATED'
                WHERE tenant_id = ? AND agent_id = ? AND status = 'ACTIVE'
                """, tenantId, agentId);
    }

    public void revokeAllForAgent(UUID tenantId, UUID agentId) {
        jdbcTemplate.update("""
                UPDATE agent_credentials
                SET status = 'REVOKED'
                WHERE tenant_id = ? AND agent_id = ? AND status = 'ACTIVE'
                """, tenantId, agentId);
    }

    private AgentCredentialRecord mapRow(ResultSet rs, int rowNum) throws SQLException {
        Timestamp expiresAt = rs.getTimestamp("expires_at");
        return new AgentCredentialRecord(
                rs.getObject("id", UUID.class),
                rs.getObject("tenant_id", UUID.class),
                rs.getObject("agent_id", UUID.class),
                rs.getString("credential_type"),
                rs.getString("key_id"),
                rs.getString("public_key_reference"),
                rs.getString("status"),
                expiresAt == null ? null : expiresAt.toInstant(),
                rs.getTimestamp("created_at").toInstant());
    }
}
