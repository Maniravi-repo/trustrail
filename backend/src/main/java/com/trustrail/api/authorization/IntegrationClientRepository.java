package com.trustrail.api.authorization;

import java.sql.Timestamp;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class IntegrationClientRepository {

    private final JdbcTemplate jdbcTemplate;

    public IntegrationClientRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public IntegrationResponse register(UUID tenantId, UUID actorId, IntegrationCreateRequest request) {
        return jdbcTemplate.queryForObject("""
                INSERT INTO integration_clients (tenant_id, client_id, name, created_by)
                VALUES (?, ?, ?, ?)
                RETURNING id, client_id, name, status, created_at
                """, (resultSet, rowNumber) -> new IntegrationResponse(
                resultSet.getObject("id", UUID.class), resultSet.getString("client_id"),
                resultSet.getString("name"), resultSet.getString("status"),
                resultSet.getTimestamp("created_at").toInstant()),
                tenantId, request.clientId(), request.name(), actorId);
    }

    public List<IntegrationResponse> list(UUID tenantId) {
        return jdbcTemplate.query("""
                SELECT id, client_id, name, status, created_at
                FROM integration_clients
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                """, (resultSet, rowNumber) -> new IntegrationResponse(
                resultSet.getObject("id", UUID.class), resultSet.getString("client_id"),
                resultSet.getString("name"), resultSet.getString("status"),
                resultSet.getTimestamp("created_at").toInstant()), tenantId);
    }

    public Optional<IntegrationActorRecord> findActive(UUID tenantId, String clientId) {
        List<IntegrationActorRecord> matches = jdbcTemplate.query("""
                SELECT id, client_id, name, status, created_at
                FROM integration_clients
                WHERE tenant_id = ? AND client_id = ? AND status = 'ACTIVE'
                """, (resultSet, rowNumber) -> new IntegrationActorRecord(
                resultSet.getObject("id", UUID.class), resultSet.getString("client_id"),
                resultSet.getString("name"), resultSet.getString("status"),
                resultSet.getTimestamp("created_at").toInstant()), tenantId, clientId);
        return matches.stream().findFirst();
    }

    public record IntegrationActorRecord(UUID id, String clientId, String name, String status, java.time.Instant createdAt) { }
}
