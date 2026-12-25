package com.trustrail.api.agent;

import java.sql.Timestamp;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

@Repository
public class AgentPassportRepository {

    private static final String COLUMNS = """
            id, tenant_id, agent_key, name, owner_user_id, framework, environment, status, created_at, revoked_at
            """;

    private static final RowMapper<AgentRecord> AGENT_ROW_MAPPER = (resultSet, rowNumber) -> {
        Timestamp createdAt = resultSet.getTimestamp("created_at");
        Timestamp revokedAt = resultSet.getTimestamp("revoked_at");
        return new AgentRecord(
                resultSet.getObject("id", UUID.class),
                resultSet.getObject("tenant_id", UUID.class),
                resultSet.getString("agent_key"),
                resultSet.getString("name"),
                resultSet.getObject("owner_user_id", UUID.class),
                resultSet.getString("framework"),
                AgentEnvironment.valueOf(resultSet.getString("environment")),
                AgentStatus.valueOf(resultSet.getString("status")),
                createdAt.toInstant(),
                revokedAt == null ? null : revokedAt.toInstant());
    };

    private final JdbcTemplate jdbcTemplate;

    public AgentPassportRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public boolean isActiveOwner(UUID tenantId, UUID ownerUserId) {
        Boolean active = jdbcTemplate.queryForObject("""
                SELECT EXISTS (
                    SELECT 1 FROM users
                    WHERE tenant_id = ? AND id = ? AND status = 'ACTIVE'
                )
                """, Boolean.class, tenantId, ownerUserId);
        return Boolean.TRUE.equals(active);
    }

    public AgentRecord insert(UUID tenantId, AgentCreateRequest request) {
        return jdbcTemplate.queryForObject("""
                INSERT INTO agents (tenant_id, agent_key, name, owner_user_id, framework, environment)
                VALUES (?, ?, ?, ?, ?, ?)
                RETURNING id, tenant_id, agent_key, name, owner_user_id, framework,
                          environment, status, created_at, revoked_at
                """, AGENT_ROW_MAPPER,
                tenantId,
                request.agentKey(),
                request.name(),
                request.ownerUserId(),
                request.framework(),
                request.environment().name());
    }

    public List<AgentRecord> findAll(UUID tenantId) {
        return jdbcTemplate.query("""
                SELECT %s
                FROM agents
                WHERE tenant_id = ?
                ORDER BY created_at DESC, id DESC
                """.formatted(COLUMNS), AGENT_ROW_MAPPER, tenantId);
    }

    public Optional<AgentRecord> findByIdForUpdate(UUID tenantId, UUID agentId) {
        List<AgentRecord> agents = jdbcTemplate.query("""
                SELECT %s
                FROM agents
                WHERE tenant_id = ? AND id = ?
                FOR UPDATE
                """.formatted(COLUMNS), AGENT_ROW_MAPPER, tenantId, agentId);
        return agents.stream().findFirst();
    }

    public AgentRecord updateStatus(UUID tenantId, UUID agentId, AgentStatus status, Timestamp revokedAt) {
        jdbcTemplate.update("""
                UPDATE agents
                SET status = ?, revoked_at = ?
                WHERE tenant_id = ? AND id = ?
                """, status.name(), revokedAt, tenantId, agentId);
        return findByIdForUpdate(tenantId, agentId)
                .orElseThrow(() -> new IllegalStateException("Agent disappeared during a locked update"));
    }
}
