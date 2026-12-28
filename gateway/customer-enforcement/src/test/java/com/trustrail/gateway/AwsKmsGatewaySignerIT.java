package com.trustrail.gateway;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;

/**
 * Opt-in integration test against a real customer-side AWS KMS Ed25519 key
 * using the gateway workload IAM identity (no TrustRail Cloud {@code AssumeRole}).
 *
 * <p>Run explicitly with:
 * <pre>
 * TRUSTRAIL_RUN_AWS_KMS_IT=true \
 * AWS_KMS_GATEWAY_KEY_ARN=arn:aws:kms:... \
 * AWS_KMS_REGION=us-east-1 \
 * ./backend/mvnw -f gateway/customer-enforcement/pom.xml -B -Dtest=AwsKmsGatewaySignerIT test
 * </pre>
 * Optional negative test input: {@code AWS_KMS_INVALID_KEY_ARN}.
 */
@EnabledIfEnvironmentVariable(named = "TRUSTRAIL_RUN_AWS_KMS_IT", matches = "true")
class AwsKmsGatewaySignerIT {

    @Test
    void coSignsAndVerifiesAgainstLiveAwsKmsEd25519Key() {
        String keyArn = requiredEnv("AWS_KMS_GATEWAY_KEY_ARN");
        String region = requiredEnv("AWS_KMS_REGION");

        AwsKmsGatewaySigner signer = new AwsKmsGatewaySigner(keyArn, region, "live-it-gateway-key");
        try {
            assertTrue(signer.isHardwareBacked());
            assertFalse(signer.isEphemeral());
            byte[] payload = "TrustRail live AWS KMS gateway co-sign IT payload".getBytes(StandardCharsets.UTF_8);
            String signature = signer.sign(payload);
            assertNotNull(signature);
            assertTrue(GatewaySigner.verifyEd25519(signer.publicKeyX509Base64(), payload, signature));
            assertFalse(GatewaySigner.verifyEd25519(
                    signer.publicKeyX509Base64(), "tampered".getBytes(StandardCharsets.UTF_8), signature));
        } finally {
            signer.close();
        }

        String invalidKeyArn = System.getenv("AWS_KMS_INVALID_KEY_ARN");
        if (invalidKeyArn != null && !invalidKeyArn.isBlank()) {
            assertThrows(IllegalStateException.class, () -> {
                AwsKmsGatewaySigner bad = new AwsKmsGatewaySigner(invalidKeyArn, region, "bad-key");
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
