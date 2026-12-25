package com.trustrail.api.audit;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

@Component
public class AuditChainWriter {

    private final JdbcTemplate jdbcTemplate;
    private final ObjectMapper objectMapper;

    public AuditChainWriter(JdbcTemplate jdbcTemplate, ObjectMapper objectMapper) {
        this.jdbcTemplate = jdbcTemplate;
        this.objectMapper = objectMapper;
    }

    public void append(
            UUID tenantId,
            UUID actorId,
            String eventType,
            String resourceType,
            UUID resourceId,
            Map<String, Object> eventPayload) {
        append(tenantId, "USER", actorId, eventType, resourceType, resourceId, eventPayload);
    }

    public void appendIntegration(
            UUID tenantId,
            UUID integrationId,
            String eventType,
            String resourceType,
            UUID resourceId,
            Map<String, Object> eventPayload) {
        append(tenantId, "INTEGRATION", integrationId, eventType, resourceType, resourceId, eventPayload);
    }

    private void append(
            UUID tenantId,
            String actorType,
            UUID actorId,
            String eventType,
            String resourceType,
            UUID resourceId,
            Map<String, Object> eventPayload) {
        jdbcTemplate.query("SELECT pg_advisory_xact_lock(hashtext(?), hashtext(?))", resultSet -> { },
                tenantId.toString(), "trustrail-audit-chain");

        List<String> previousHashes = jdbcTemplate.query("""
                SELECT event_hash
                FROM audit_events
                WHERE tenant_id = ?
                ORDER BY chain_seq DESC
                LIMIT 1
                """, (resultSet, rowNumber) -> resultSet.getString(1), tenantId);
        String previousHash = previousHashes.stream().findFirst().orElse(null);

        String payloadJson;
        try {
            payloadJson = objectMapper.writeValueAsString(new LinkedHashMap<>(eventPayload));
        } catch (JsonProcessingException exception) {
            throw new IllegalStateException("Could not serialize the audit payload", exception);
        }

        Instant occurredAt = Instant.now().truncatedTo(ChronoUnit.MICROS);
        String eventHash = sha256(
                tenantId.toString(), actorType, actorId.toString(), eventType,
                resourceType, resourceId.toString(), payloadJson,
                previousHash == null ? "" : previousHash, occurredAt.toString());
        jdbcTemplate.update("""
                INSERT INTO audit_events (
                    tenant_id, actor_type, actor_id, event_type, resource_type, resource_id,
                    event_payload, previous_event_hash, event_hash, occurred_at
                ) VALUES (?, ?, ?, ?, ?, ?, CAST(? AS jsonb), ?, ?, ?)
                """, tenantId, actorType, actorId, eventType, resourceType, resourceId, payloadJson,
                previousHash, eventHash, Timestamp.from(occurredAt));
    }

    private static String sha256(String... values) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            for (String value : values) {
                byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
                digest.update(ByteBuffer.allocate(Integer.BYTES).putInt(bytes.length).array());
                digest.update(bytes);
            }
            return java.util.HexFormat.of().formatHex(digest.digest());
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }
}
