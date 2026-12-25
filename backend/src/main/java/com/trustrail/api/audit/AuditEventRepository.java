package com.trustrail.api.audit;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class AuditEventRepository {

    private final JdbcTemplate jdbcTemplate;
    private final ObjectMapper objectMapper;

    public AuditEventRepository(JdbcTemplate jdbcTemplate, ObjectMapper objectMapper) {
        this.jdbcTemplate = jdbcTemplate;
        this.objectMapper = objectMapper;
    }

    public List<AuditEventResponse> search(
            UUID tenantId, String resourceType, UUID resourceId, String eventType, int limit) {
        StringBuilder sql = new StringBuilder("""
                SELECT id, chain_seq, actor_type, actor_id, event_type, resource_type, resource_id,
                       event_payload, previous_event_hash, event_hash, occurred_at
                FROM audit_events
                WHERE tenant_id = ?
                """);
        List<Object> params = new ArrayList<>();
        params.add(tenantId);
        if (resourceType != null && !resourceType.isBlank()) {
            sql.append(" AND resource_type = ?");
            params.add(resourceType);
        }
        if (resourceId != null) {
            sql.append(" AND resource_id = ?");
            params.add(resourceId);
        }
        if (eventType != null && !eventType.isBlank()) {
            sql.append(" AND event_type = ?");
            params.add(eventType);
        }
        sql.append(" ORDER BY chain_seq DESC LIMIT ?");
        params.add(limit);

        return jdbcTemplate.query(sql.toString(), (resultSet, rowNumber) -> new AuditEventResponse(
                resultSet.getObject("id", UUID.class),
                resultSet.getLong("chain_seq"),
                resultSet.getString("actor_type"),
                resultSet.getObject("actor_id", UUID.class),
                resultSet.getString("event_type"),
                resultSet.getString("resource_type"),
                resultSet.getObject("resource_id", UUID.class),
                readPayload(resultSet.getString("event_payload")),
                resultSet.getString("previous_event_hash"),
                resultSet.getString("event_hash"),
                resultSet.getTimestamp("occurred_at").toInstant()), params.toArray());
    }

    private Map<String, Object> readPayload(String json) {
        try {
            return objectMapper.readValue(json, new TypeReference<>() { });
        } catch (JsonProcessingException exception) {
            throw new IllegalStateException("Could not read audit event payload", exception);
        }
    }
}
