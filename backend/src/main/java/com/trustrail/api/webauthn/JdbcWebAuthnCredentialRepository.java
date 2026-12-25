package com.trustrail.api.webauthn;

import java.nio.ByteBuffer;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import com.yubico.webauthn.CredentialRepository;
import com.yubico.webauthn.RegisteredCredential;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.PublicKeyCredentialDescriptor;
import com.yubico.webauthn.data.exception.Base64UrlException;
import org.springframework.jdbc.core.JdbcTemplate;

public class JdbcWebAuthnCredentialRepository implements CredentialRepository {

    private final JdbcTemplate jdbcTemplate;
    private final UUID tenantId;

    public JdbcWebAuthnCredentialRepository(JdbcTemplate jdbcTemplate, UUID tenantId) {
        this.jdbcTemplate = jdbcTemplate;
        this.tenantId = tenantId;
    }

    @Override
    public Set<PublicKeyCredentialDescriptor> getCredentialIdsForUsername(String username) {
        UUID userId = parseUserId(username);
        return new HashSet<>(jdbcTemplate.query("""
                SELECT credential_id
                FROM webauthn_credentials
                WHERE tenant_id = ? AND user_id = ?
                ORDER BY created_at, id
                """, (resultSet, rowNumber) -> PublicKeyCredentialDescriptor.builder()
                .id(decodeBase64Url(resultSet.getString("credential_id")))
                .build(), tenantId, userId));
    }

    @Override
    public Optional<ByteArray> getUserHandleForUsername(String username) {
        UUID userId = parseUserId(username);
        Boolean userExists = jdbcTemplate.queryForObject("""
                SELECT EXISTS (SELECT 1 FROM users WHERE tenant_id = ? AND id = ? AND status = 'ACTIVE')
                """, Boolean.class, tenantId, userId);
        return Boolean.TRUE.equals(userExists) ? Optional.of(userHandle(userId)) : Optional.empty();
    }

    @Override
    public Optional<String> getUsernameForUserHandle(ByteArray userHandle) {
        UUID userId = userId(userHandle);
        Boolean userExists = jdbcTemplate.queryForObject("""
                SELECT EXISTS (SELECT 1 FROM users WHERE tenant_id = ? AND id = ? AND status = 'ACTIVE')
                """, Boolean.class, tenantId, userId);
        return Boolean.TRUE.equals(userExists) ? Optional.of(userId.toString()) : Optional.empty();
    }

    @Override
    public Optional<RegisteredCredential> lookup(ByteArray credentialId, ByteArray suppliedUserHandle) {
        List<RegisteredCredential> credentials = jdbcTemplate.query("""
                SELECT user_id, public_key_cose, signature_count
                FROM webauthn_credentials
                WHERE tenant_id = ? AND credential_id = ? AND user_id = ?
                """, (resultSet, rowNumber) -> {
            UUID userId = resultSet.getObject("user_id", UUID.class);
            return RegisteredCredential.builder()
                    .credentialId(credentialId)
                    .userHandle(userHandle(userId))
                    .publicKeyCose(decodeBase64Url(resultSet.getString("public_key_cose")))
                    .signatureCount(resultSet.getLong("signature_count"))
                    .build();
        }, tenantId, credentialId.getBase64Url(), userId(suppliedUserHandle));
        return credentials.stream().findFirst();
    }

    @Override
    public Set<RegisteredCredential> lookupAll(ByteArray credentialId) {
        return new HashSet<>(jdbcTemplate.query("""
                SELECT user_id, public_key_cose, signature_count
                FROM webauthn_credentials
                WHERE tenant_id = ? AND credential_id = ?
                """, (resultSet, rowNumber) -> {
            UUID userId = resultSet.getObject("user_id", UUID.class);
            return RegisteredCredential.builder()
                    .credentialId(credentialId)
                    .userHandle(userHandle(userId))
                    .publicKeyCose(decodeBase64Url(resultSet.getString("public_key_cose")))
                    .signatureCount(resultSet.getLong("signature_count"))
                    .build();
        }, tenantId, credentialId.getBase64Url()));
    }

    public void store(UUID userId, ByteArray credentialId, ByteArray publicKeyCose, long signatureCount) {
        jdbcTemplate.update("""
                INSERT INTO webauthn_credentials (
                    tenant_id, user_id, credential_id, public_key_cose, signature_count
                ) VALUES (?, ?, ?, ?, ?)
                """, tenantId, userId, credentialId.getBase64Url(), publicKeyCose.getBase64Url(), signatureCount);
    }

    public void updateSignatureCount(UUID userId, ByteArray credentialId, long signatureCount) {
        int updated = jdbcTemplate.update("""
                UPDATE webauthn_credentials
                SET signature_count = ?, last_used_at = now()
                WHERE tenant_id = ? AND user_id = ? AND credential_id = ?
                """, signatureCount, tenantId, userId, credentialId.getBase64Url());
        if (updated != 1) {
            throw new IllegalStateException("Verified WebAuthn credential disappeared before counter update");
        }
    }

    private static UUID parseUserId(String username) {
        try {
            return UUID.fromString(username);
        } catch (RuntimeException exception) {
            throw new IllegalArgumentException("WebAuthn username must be an internal user UUID", exception);
        }
    }

    private static ByteArray decodeBase64Url(String encoded) {
        try {
            return ByteArray.fromBase64Url(encoded);
        } catch (Base64UrlException exception) {
            throw new IllegalStateException("Stored WebAuthn data is not valid base64url", exception);
        }
    }

    private static ByteArray userHandle(UUID userId) {
        return new ByteArray(ByteBuffer.allocate(16)
                .putLong(userId.getMostSignificantBits())
                .putLong(userId.getLeastSignificantBits())
                .array());
    }

    private static UUID userId(ByteArray userHandle) {
        ByteBuffer bytes = ByteBuffer.wrap(userHandle.getBytes());
        if (bytes.remaining() != 16) {
            throw new IllegalArgumentException("WebAuthn user handle must be 16 bytes");
        }
        return new UUID(bytes.getLong(), bytes.getLong());
    }
}
