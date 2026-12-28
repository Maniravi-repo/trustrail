package com.trustrail.api.authorization;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;

/**
 * Opt-in integration test against a real AWS KMS Ed25519 key
 * ({@code ECC_NIST_EDWARDS25519}, {@code SIGN_VERIFY}, {@code ED25519_SHA_512},
 * {@code MessageType.RAW}).
 *
 * <p>Run explicitly with:
 * <pre>
 * TRUSTRAIL_RUN_AWS_KMS_IT=true \
 * AWS_KMS_DECISION_KEY_ARN=arn:aws:kms:... \
 * AWS_KMS_REGION=us-east-1 \
 * ./backend/mvnw -f backend/pom.xml -B -Dtest=AwsKmsDecisionSignerIT test
 * </pre>
 * Optional Stage 3 cross-account inputs: {@code AWS_KMS_ASSUME_ROLE_ARN} and
 * {@code AWS_KMS_EXTERNAL_ID}. Optional negative test input:
 * {@code AWS_KMS_INVALID_KEY_ARN} (e.g. a symmetric or RSA key).
 */
@EnabledIfEnvironmentVariable(named = "TRUSTRAIL_RUN_AWS_KMS_IT", matches = "true")
class AwsKmsDecisionSignerIT {

    @Test
    void signsAndVerifiesAgainstLiveAwsKmsEd25519Key() {
        String keyArn = requiredEnv("AWS_KMS_DECISION_KEY_ARN");
        String region = requiredEnv("AWS_KMS_REGION");
        String assumeRoleArn = System.getenv("AWS_KMS_ASSUME_ROLE_ARN");
        String externalId = System.getenv("AWS_KMS_EXTERNAL_ID");

        AwsKmsDecisionSigner signer = new AwsKmsDecisionSigner(
                keyArn, region, "live-it-decision-key", assumeRoleArn, externalId);
        try {
            assertTrue(signer.isHardwareBacked());
            assertFalse(signer.isEphemeral());
            byte[] payload = "TrustRail live AWS KMS decision IT payload".getBytes(StandardCharsets.UTF_8);
            String signature = signer.sign(payload);
            assertNotNull(signature);
            assertTrue(signer.verify(payload, signature));
            assertFalse(signer.verify("tampered".getBytes(StandardCharsets.UTF_8), signature));
        } finally {
            signer.close();
        }

        String invalidKeyArn = System.getenv("AWS_KMS_INVALID_KEY_ARN");
        if (invalidKeyArn != null && !invalidKeyArn.isBlank()) {
            assertThrows(IllegalStateException.class, () -> {
                AwsKmsDecisionSigner bad = new AwsKmsDecisionSigner(
                        invalidKeyArn, region, "bad-key", assumeRoleArn, externalId);
                bad.close();
            });
        }
    }

    private static String requiredEnv(String name) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) {
            throw new IllegalStateException("Missing required env var for live AWS KMS IT: " + name);
        }
        return value.trim();
    }
}
