package com.trustrail.api.webauthn;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class WebAuthnChallengeRepository {

    private final JdbcTemplate jdbcTemplate;

    public WebAuthnChallengeRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public UUID create(
            UUID tenantId,
            UUID userId,
            String purpose,
            UUID resourceId,
            String requestJson,
            String payloadHash) {
        UUID challengeId = UUID.randomUUID();
        jdbcTemplate.update("""
                INSERT INTO webauthn_challenges (
                    id, tenant_id, user_id, purpose, resource_id, request_json, payload_hash, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, now() + interval '5 minutes')
                """, challengeId, tenantId, userId, purpose, resourceId, requestJson, payloadHash);
        return challengeId;
    }

    public Optional<WebAuthnChallengeRecord> findForUpdate(
            UUID tenantId, UUID userId, UUID challengeId, String purpose) {
        List<WebAuthnChallengeRecord> challenges = jdbcTemplate.query("""
                SELECT id, purpose, resource_id, request_json, payload_hash
                FROM webauthn_challenges
                WHERE tenant_id = ? AND user_id = ? AND id = ? AND purpose = ?
                  AND consumed_at IS NULL AND expires_at > now()
                FOR UPDATE
                """, (resultSet, rowNumber) -> new WebAuthnChallengeRecord(
                resultSet.getObject("id", UUID.class),
                resultSet.getString("purpose"),
                resultSet.getObject("resource_id", UUID.class),
                resultSet.getString("request_json"),
                resultSet.getString("payload_hash")), tenantId, userId, challengeId, purpose);
        return challenges.stream().findFirst();
    }

    public void consume(UUID tenantId, UUID challengeId) {
        jdbcTemplate.update("""
                UPDATE webauthn_challenges
                SET consumed_at = now()
                WHERE tenant_id = ? AND id = ? AND consumed_at IS NULL
                """, tenantId, challengeId);
    }
}
