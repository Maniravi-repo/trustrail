package com.trustrail.api.authorization;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import com.trustrail.api.security.BackendProductionConfigValidator;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.services.kms.model.DescribeKeyRequest;
import software.amazon.awssdk.services.kms.model.DescribeKeyResponse;
import software.amazon.awssdk.services.kms.model.GetPublicKeyRequest;
import software.amazon.awssdk.services.kms.model.GetPublicKeyResponse;
import software.amazon.awssdk.services.kms.model.KeyMetadata;
import software.amazon.awssdk.services.kms.model.KeySpec;
import software.amazon.awssdk.services.kms.model.KeyState;
import software.amazon.awssdk.services.kms.model.KeyUsageType;
import software.amazon.awssdk.services.kms.model.MessageType;
import software.amazon.awssdk.services.kms.model.SignRequest;
import software.amazon.awssdk.services.kms.model.SignResponse;
import software.amazon.awssdk.services.kms.model.SigningAlgorithmSpec;

class AwsKmsDecisionSignerTest {

    private static final String KEY_ARN = "arn:aws:kms:us-east-1:444455556666:key/decision-ed25519-1";

    @Test
    void enforcesEd25519ContractStsExternalIdBoundedRetryAndProductionGuard() throws Exception {
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        String pubB64 = Base64.getEncoder().encodeToString(pair.getPublic().getEncoded());

        AwsKmsDecisionSigner signer = new AwsKmsDecisionSigner(
                new AwsKmsSigningClient(
                        new StubKms(pair, KeySpec.ECC_NIST_EDWARDS25519, KeyUsageType.SIGN_VERIFY,
                                KeyState.ENABLED, true, List.of(SigningAlgorithmSpec.ED25519_SHA_512), 0, new AtomicInteger()),
                        KEY_ARN, "prod-decision-k1", 3, 0L));
        assertTrue(signer.isHardwareBacked());
        assertFalse(signer.isEphemeral());
        assertEquals("prod-decision-k1", signer.keyId());
        assertEquals(pubB64, signer.publicKeyX509Base64());

        byte[] payload = "TRUSTRAIL:DECISION:V1:test".getBytes(StandardCharsets.UTF_8);
        String sig = signer.sign(payload);
        assertTrue(signer.verify(payload, sig));

        // AssumeRole WITHOUT ExternalId MUST be rejected immediately (confused-deputy protection).
        assertThrows(IllegalArgumentException.class, () -> new AwsKmsSigningClient(
                KEY_ARN, "us-east-1", "prod-decision-k1",
                "arn:aws:iam::999988887777:role/trustrail-customer-kms", ""));

        // Oversized payload > 4096 bytes rejected.
        assertThrows(IllegalArgumentException.class, () -> signer.sign(new byte[4097]));

        // Non-retryable credential/access failure fails closed immediately with 1 call (no software fallback).
        AtomicInteger accessDeniedCalls = new AtomicInteger();
        assertThrows(IllegalStateException.class, () -> new AwsKmsSigningClient(
                new AwsKmsSigningClient.KmsOperations() {
                    @Override
                    public DescribeKeyResponse describeKey(DescribeKeyRequest request) {
                        accessDeniedCalls.incrementAndGet();
                        throw AwsServiceException.builder()
                                .statusCode(403)
                                .awsErrorDetails(AwsErrorDetails.builder().errorCode("AccessDeniedException").build())
                                .message("Cross-tenant key access denied")
                                .build();
                    }

                    @Override public GetPublicKeyResponse getPublicKey(GetPublicKeyRequest request) { throw new AssertionError(); }
                    @Override public SignResponse sign(SignRequest request) { throw new AssertionError(); }
                },
                KEY_ARN, "cross-tenant", 3, 0L));
        assertEquals(1, accessDeniedCalls.get());

        // BackendProductionConfigValidator accepts hardware-backed AwsKmsDecisionSigner when require-hardware-backed=true.
        BackendProductionConfigValidator validator = new BackendProductionConfigValidator(
                true, "rev-token", true, true, "", "", "", "",
                "prod-decision-k1", true, false, true, null, signer);
        assertTrue(validator.collectViolations().stream().noneMatch(m -> m.contains("DecisionSigner")));
        assertTrue(validator.collectViolations().stream().noneMatch(m -> m.contains("ephemeral")));
        assertTrue(validator.collectViolations().stream().noneMatch(m -> m.contains("hardware-backed")));

        // Persistent throttling fails closed after maxAttempts.
        AtomicInteger throttleCalls = new AtomicInteger();
        assertThrows(IllegalStateException.class, () -> new AwsKmsSigningClient(
                new StubKms(pair, KeySpec.ECC_NIST_EDWARDS25519, KeyUsageType.SIGN_VERIFY,
                        KeyState.ENABLED, true, List.of(SigningAlgorithmSpec.ED25519_SHA_512), 10, throttleCalls),
                KEY_ARN, "throttled", 3, 0L));
        assertEquals(3, throttleCalls.get());
    }

    private static final class StubKms implements AwsKmsSigningClient.KmsOperations {
        private final KeyPair pair;
        private final KeySpec spec;
        private final KeyUsageType usage;
        private final KeyState state;
        private final boolean enabled;
        private final List<SigningAlgorithmSpec> advertised;
        private final int throttleFailures;
        private final AtomicInteger calls;

        StubKms(KeyPair pair, KeySpec spec, KeyUsageType usage, KeyState state, boolean enabled,
                List<SigningAlgorithmSpec> advertised, int throttleFailures, AtomicInteger calls) {
            this.pair = pair;
            this.spec = spec;
            this.usage = usage;
            this.state = state;
            this.enabled = enabled;
            this.advertised = advertised;
            this.throttleFailures = throttleFailures;
            this.calls = calls;
        }

        @Override
        public DescribeKeyResponse describeKey(DescribeKeyRequest request) {
            return DescribeKeyResponse.builder()
                    .keyMetadata(KeyMetadata.builder()
                            .keyId(request.keyId())
                            .enabled(enabled)
                            .keyState(state)
                            .keySpec(spec)
                            .keyUsage(usage)
                            .signingAlgorithms(advertised)
                            .build())
                    .build();
        }

        @Override
        public GetPublicKeyResponse getPublicKey(GetPublicKeyRequest request) {
            return GetPublicKeyResponse.builder()
                    .keyId(request.keyId())
                    .keySpec(spec)
                    .keyUsage(usage)
                    .signingAlgorithms(advertised)
                    .publicKey(SdkBytes.fromByteArray(pair.getPublic().getEncoded()))
                    .build();
        }

        @Override
        public SignResponse sign(SignRequest request) {
            assertEquals(SigningAlgorithmSpec.ED25519_SHA_512, request.signingAlgorithm());
            assertEquals(MessageType.RAW, request.messageType());
            if (calls.incrementAndGet() <= throttleFailures) {
                throw AwsServiceException.builder()
                        .statusCode(429)
                        .awsErrorDetails(AwsErrorDetails.builder().errorCode("ThrottlingException").build())
                        .message("Rate exceeded")
                        .build();
            }
            try {
                Signature s = Signature.getInstance("Ed25519");
                s.initSign(pair.getPrivate());
                s.update(request.message().asByteArray());
                return SignResponse.builder()
                        .keyId(request.keyId())
                        .signingAlgorithm(SigningAlgorithmSpec.ED25519_SHA_512)
                        .signature(SdkBytes.fromByteArray(s.sign()))
                        .build();
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        }
    }
}
