package com.trustrail.api.authorization;

import java.sql.Timestamp;
import java.util.List;
import java.util.Optional;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class SigningKeyRepository {

    private final JdbcTemplate jdbcTemplate;

    public SigningKeyRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public void registerCurrent(DecisionSigner signingService) {
        int inserted = jdbcTemplate.update("""
                INSERT INTO decision_signing_keys (key_id, algorithm, public_key_x509_base64)
                VALUES (?, 'Ed25519', ?)
                ON CONFLICT (key_id) DO NOTHING
                """, signingService.keyId(), signingService.publicKeyX509Base64());
        if (inserted == 0) {
            String existingKey = jdbcTemplate.queryForObject("""
                    SELECT public_key_x509_base64 FROM decision_signing_keys WHERE key_id = ?
                    """, String.class, signingService.keyId());
            if (!signingService.publicKeyX509Base64().equals(existingKey)) {
                throw new IllegalStateException("Decision signing key ID is already registered to another public key");
            }
        }
    }

    public Optional<SigningKeyRecord> findByKeyId(String keyId) {
        List<SigningKeyRecord> keys = jdbcTemplate.query("""
                SELECT key_id, algorithm, public_key_x509_base64, created_at, retired_at
                FROM decision_signing_keys
                WHERE key_id = ?
                """, (resultSet, rowNumber) -> {
            Timestamp retiredAt = resultSet.getTimestamp("retired_at");
            return new SigningKeyRecord(
                    resultSet.getString("key_id"),
                    resultSet.getString("algorithm"),
                    resultSet.getString("public_key_x509_base64"),
                    resultSet.getTimestamp("created_at").toInstant(),
                    retiredAt == null ? null : retiredAt.toInstant());
        }, keyId);
        return keys.stream().findFirst();
    }

    public record SigningKeyRecord(
            String keyId,
            String algorithm,
            String publicKeyX509Base64,
            java.time.Instant createdAt,
            java.time.Instant retiredAt) { }
}
