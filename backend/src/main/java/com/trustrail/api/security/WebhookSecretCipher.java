package com.trustrail.api.security;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.UUID;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

/**
 * AES-256-GCM envelope cipher for encrypting per-tenant webhook HMAC secrets
 * at rest inside {@code tenant_alert_webhooks}. Binds {@code tenantId} as GCM
 * Additional Authenticated Data (AAD) so ciphertext copied across tenants
 * fails authentication immediately.
 */
@Component
public class WebhookSecretCipher {

    private static final String PREFIX = "enc:v1:";
    private static final int KEY_BYTES = 32;
    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final SecretKeySpec keySpec;

    @Autowired
    public WebhookSecretCipher(
            @Value("${trustrail.alerts.secret-encryption-key-base64:}") String keyBase64) {
        if (keyBase64 == null || keyBase64.isBlank()) {
            this.keySpec = null;
        } else {
            byte[] decoded;
            try {
                decoded = Base64.getDecoder().decode(keyBase64.trim());
            } catch (IllegalArgumentException exception) {
                throw new IllegalStateException(
                        "trustrail.alerts.secret-encryption-key-base64 must be valid base64", exception);
            }
            if (decoded.length != KEY_BYTES) {
                throw new IllegalStateException(
                        "trustrail.alerts.secret-encryption-key-base64 must decode to exactly 32 bytes (AES-256)");
            }
            this.keySpec = new SecretKeySpec(decoded, "AES");
        }
    }

    public boolean isConfigured() {
        return keySpec != null;
    }

    public String encrypt(UUID tenantId, String plaintextSecret) {
        if (keySpec == null) {
            throw new ResponseStatusException(
                    HttpStatus.SERVICE_UNAVAILABLE,
                    "trustrail.alerts.secret-encryption-key-base64 is not configured (failing closed)");
        }
        if (plaintextSecret == null || plaintextSecret.isBlank()) {
            throw new ResponseStatusException(
                    HttpStatus.UNPROCESSABLE_ENTITY, "Webhook HMAC secret must not be blank");
        }
        try {
            byte[] iv = new byte[IV_BYTES];
            RANDOM.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(tenantId.toString().getBytes(StandardCharsets.UTF_8));
            byte[] ciphertext = cipher.doFinal(plaintextSecret.getBytes(StandardCharsets.UTF_8));
            Base64.Encoder b64 = Base64.getEncoder();
            return PREFIX + b64.encodeToString(iv) + ":" + b64.encodeToString(ciphertext);
        } catch (Exception exception) {
            throw new IllegalStateException("Failed to encrypt tenant webhook HMAC secret", exception);
        }
    }

    public String decrypt(UUID tenantId, String encoded) {
        if (keySpec == null) {
            throw new IllegalStateException(
                    "trustrail.alerts.secret-encryption-key-base64 is not configured (cannot decrypt webhook secret)");
        }
        if (encoded == null || !encoded.startsWith(PREFIX)) {
            throw new IllegalStateException("Refusing to use non-encrypted webhook HMAC secret");
        }
        String[] parts = encoded.substring(PREFIX.length()).split(":", -1);
        if (parts.length != 2 || parts[0].isBlank() || parts[1].isBlank()) {
            throw new IllegalStateException("Malformed encrypted webhook HMAC secret");
        }
        try {
            byte[] iv = Base64.getDecoder().decode(parts[0]);
            byte[] ciphertext = Base64.getDecoder().decode(parts[1]);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, keySpec, new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(tenantId.toString().getBytes(StandardCharsets.UTF_8));
            return new String(cipher.doFinal(ciphertext), StandardCharsets.UTF_8);
        } catch (Exception exception) {
            throw new IllegalStateException("Failed to decrypt tenant webhook HMAC secret (tampered or wrong key/tenant)", exception);
        }
    }
}
