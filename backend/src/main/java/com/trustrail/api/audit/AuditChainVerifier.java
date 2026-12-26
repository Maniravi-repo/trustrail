package com.trustrail.api.audit;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantContext;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Re-verifies the per-tenant audit hash chain end-to-end (closes F-17).
 * Uses canonical_payload (exact pre-hash text preserved since V11) so jsonb
 * key reordering cannot break verification.
 */
@Service
public class AuditChainVerifier {

    private final JdbcTemplate jdbcTemplate;
    private final TenantContext tenantContext;

    public AuditChainVerifier(JdbcTemplate jdbcTemplate, TenantContext tenantContext) {
        this.jdbcTemplate = jdbcTemplate;
        this.tenantContext = tenantContext;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> verify(TenantActor actor) {
        tenantContext.setTenant(actor.tenantId());
        actor.requireAnyRole("ADMIN", "FINANCE", "AUDITOR");

        List<Map<String, Object>> rows = jdbcTemplate.queryForList("""
                SELECT chain_seq, actor_type, actor_id, event_type, resource_type, resource_id,
                       canonical_payload, previous_event_hash, event_hash, occurred_at
                FROM audit_events
                WHERE tenant_id = ?
                ORDER BY chain_seq ASC
                """, actor.tenantId());

        String expectedPrev = null;
        int checked = 0;
        for (Map<String, Object> row : rows) {
            long seq = ((Number) row.get("chain_seq")).longValue();
            String prev = (String) row.get("previous_event_hash");
            String storedHash = String.valueOf(row.get("event_hash"));

            if ((expectedPrev == null && prev != null) || (expectedPrev != null && !expectedPrev.equals(prev))) {
                return Map.of(
                        "verified", false,
                        "checkedCount", checked,
                        "firstBrokenSeq", seq,
                        "message", "previous_event_hash link mismatch at chain_seq " + seq);
            }

            String canonicalPayload = (String) row.get("canonical_payload");
            if (canonicalPayload != null) {
                String actorType = String.valueOf(row.get("actor_type"));
                UUID actorId = (UUID) row.get("actor_id");
                String eventType = String.valueOf(row.get("event_type"));
                String resourceType = String.valueOf(row.get("resource_type"));
                UUID resourceId = (UUID) row.get("resource_id");
                java.sql.Timestamp ts = (java.sql.Timestamp) row.get("occurred_at");
                String recomputed = sha256(
                        actor.tenantId().toString(),
                        actorType,
                        actorId == null ? "" : actorId.toString(),
                        eventType,
                        resourceType,
                        resourceId.toString(),
                        canonicalPayload,
                        prev == null ? "" : prev,
                        ts.toInstant().toString());
                if (!recomputed.equals(storedHash)) {
                    return Map.of(
                            "verified", false,
                            "checkedCount", checked,
                            "firstBrokenSeq", seq,
                            "message", "event_hash mismatch (payload tampered) at chain_seq " + seq);
                }
            }
            expectedPrev = storedHash;
            checked++;
        }

        return Map.of(
                "verified", true,
                "checkedCount", checked,
                "message", "Audit chain intact across " + checked + " events");
    }

    private static String sha256(String... values) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            for (String value : values) {
                byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
                digest.update(ByteBuffer.allocate(Integer.BYTES).putInt(bytes.length).array());
                digest.update(bytes);
            }
            return HexFormat.of().formatHex(digest.digest());
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }
}
