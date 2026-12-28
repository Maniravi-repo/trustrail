package com.trustrail.api.audit;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.trustrail.api.authorization.DecisionSigner;
import com.trustrail.api.authorization.TenantDecisionSignerResolver;
import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantContext;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Produces cryptographically signed audit chain checkpoints suitable for
 * export to external WORM/object-lock storage so rewriting the DB audit chain
 * becomes tamper-evident.
 */
@Service
public class AuditCheckpointService {

    private final JdbcTemplate jdbcTemplate;
    private final TenantDecisionSignerResolver signerResolver;
    private final TenantContext tenantContext;
    private final ObjectMapper objectMapper;

    public AuditCheckpointService(
            JdbcTemplate jdbcTemplate,
            DecisionSigner signer,
            TenantContext tenantContext,
            ObjectMapper objectMapper) {
        this(jdbcTemplate, TenantDecisionSignerResolver.single(signer), tenantContext, objectMapper);
    }

    @org.springframework.beans.factory.annotation.Autowired
    public AuditCheckpointService(
            JdbcTemplate jdbcTemplate,
            TenantDecisionSignerResolver signerResolver,
            TenantContext tenantContext,
            ObjectMapper objectMapper) {
        this.jdbcTemplate = jdbcTemplate;
        this.signerResolver = signerResolver;
        this.tenantContext = tenantContext;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public Map<String, Object> createCheckpoint(TenantActor actor) {
        tenantContext.setTenant(actor.tenantId());
        actor.requireAnyRole("ADMIN", "FINANCE", "AUDITOR");

        List<Map<String, Object>> latest = jdbcTemplate.queryForList("""
                SELECT chain_seq, event_hash
                FROM audit_events
                WHERE tenant_id = ?
                ORDER BY chain_seq DESC
                LIMIT 1
                """, actor.tenantId());
        if (latest.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "No audit events exist yet to checkpoint");
        }
        long chainSeq = ((Number) latest.getFirst().get("chain_seq")).longValue();
        String eventHash = String.valueOf(latest.getFirst().get("event_hash"));

        List<Map<String, Object>> existing = jdbcTemplate.queryForList("""
                SELECT id, chain_seq AS "chainSeq", event_hash AS "eventHash",
                       checkpoint_payload AS payload, signature, key_id AS "keyId",
                       created_at AS "createdAt"
                FROM audit_checkpoints
                WHERE tenant_id = ? AND chain_seq = ?
                """, actor.tenantId(), chainSeq);
        if (!existing.isEmpty()) {
            return existing.getFirst();
        }

        Instant createdAt = Instant.now().truncatedTo(ChronoUnit.MILLIS);
        Map<String, Object> payload = new TreeMap<>();
        payload.put("tenantId", actor.tenantId().toString());
        payload.put("chainSeq", chainSeq);
        payload.put("eventHash", eventHash);
        payload.put("checkpointedAt", createdAt.toString());
        String payloadJson;
        try {
            payloadJson = objectMapper.writeValueAsString(payload);
        } catch (JsonProcessingException exception) {
            throw new IllegalStateException("Could not serialize audit checkpoint", exception);
        }
        DecisionSigner tenantSigner = signerResolver.resolveForTenant(actor.tenantId());
        String signature = tenantSigner.sign(payloadJson.getBytes(StandardCharsets.UTF_8));
        UUID id = jdbcTemplate.queryForObject("""
                INSERT INTO audit_checkpoints (
                    tenant_id, chain_seq, event_hash, checkpoint_payload, signature, key_id, created_by
                ) VALUES (?, ?, ?, CAST(? AS jsonb), ?, ?, ?)
                RETURNING id
                """, UUID.class, actor.tenantId(), chainSeq, eventHash, payloadJson,
                signature, tenantSigner.keyId(), actor.userId());

        return Map.of(
                "id", id,
                "chainSeq", chainSeq,
                "eventHash", eventHash,
                "payload", payload,
                "signature", signature,
                "keyId", tenantSigner.keyId(),
                "createdAt", createdAt);
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listCheckpoints(TenantActor actor, int limit) {
        tenantContext.setTenant(actor.tenantId());
        actor.requireAnyRole("ADMIN", "FINANCE", "AUDITOR");
        return jdbcTemplate.queryForList("""
                SELECT id, chain_seq AS "chainSeq", event_hash AS "eventHash",
                       checkpoint_payload AS payload, signature, key_id AS "keyId",
                       created_at AS "createdAt"
                FROM audit_checkpoints
                WHERE tenant_id = ?
                ORDER BY chain_seq DESC
                LIMIT ?
                """, actor.tenantId(), Math.min(Math.max(limit, 1), 100));
    }
}
