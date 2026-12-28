package com.trustrail.gateway;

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

class AwsKmsGatewaySignerTest {

    private static final String KEY_ARN = "arn:aws:kms:us-east-1:111122223333:key/gw-ed25519-1";

    @Test
    void enforcesAllAwsKmsEd25519ContractAndFailClosedInvariants() throws Exception {
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        KeyPair rotatedPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        String pubB64 = Base64.getEncoder().encodeToString(pair.getPublic().getEncoded());

        // 1. Valid AWS KMS key succeeds with ED25519_SHA_512 + RAW and verifies locally.
        AtomicInteger calls = new AtomicInteger();
        AwsKmsSigningClient.KmsOperations validKms = new StubKms(
                pair, KeySpec.ECC_NIST_EDWARDS25519, KeyUsageType.SIGN_VERIFY,
                KeyState.ENABLED, true, List.of(SigningAlgorithmSpec.ED25519_SHA_512),
                SigningAlgorithmSpec.ED25519_SHA_512, false, 0, calls);
        AwsKmsGatewaySigner signer = new AwsKmsGatewaySigner(
                new AwsKmsSigningClient(validKms, KEY_ARN, "gw-kms-1", 3, 0L));
        assertTrue(signer.isHardwareBacked());
        assertFalse(signer.isEphemeral());
        assertEquals("gw-kms-1", signer.keyId());
        assertEquals(pubB64, signer.publicKeyX509Base64());
        byte[] msg = "TRUSTRAIL:PAYMENT:V1:test".getBytes(StandardCharsets.UTF_8);
        String sig = signer.sign(msg);
        assertTrue(GatewaySigner.verifyEd25519(pubB64, msg, sig));

        // 2. Old receipts remain verifiable with previously trusted public key after rotation.
        AwsKmsGatewaySigner rotatedSigner = new AwsKmsGatewaySigner(
                new AwsKmsSigningClient(
                        new StubKms(rotatedPair, KeySpec.ECC_NIST_EDWARDS25519, KeyUsageType.SIGN_VERIFY,
                                KeyState.ENABLED, true, List.of(SigningAlgorithmSpec.ED25519_SHA_512),
                                SigningAlgorithmSpec.ED25519_SHA_512, false, 0, new AtomicInteger()),
                        "arn:aws:kms:us-east-1:111122223333:key/gw-ed25519-2", "gw-kms-2", 3, 0L));
        String rotatedSig = rotatedSigner.sign(msg);
        assertTrue(GatewaySigner.verifyEd25519(pubB64, msg, sig));
        assertTrue(GatewaySigner.verifyEd25519(rotatedSigner.publicKeyX509Base64(), msg, rotatedSig));

        // 3. Wrong keySpec (ECC_NIST_P256) rejected at startup.
        assertThrows(IllegalStateException.class, () -> new AwsKmsSigningClient(
                new StubKms(pair, KeySpec.ECC_NIST_P256, KeyUsageType.SIGN_VERIFY,
                        KeyState.ENABLED, true, List.of(SigningAlgorithmSpec.ECDSA_SHA_256),
                        SigningAlgorithmSpec.ECDSA_SHA_256, false, 0, new AtomicInteger()),
                KEY_ARN, "bad-spec", 2, 0L));

        // 4. Wrong keyUsage (ENCRYPT_DECRYPT) rejected at startup.
        assertThrows(IllegalStateException.class, () -> new AwsKmsSigningClient(
                new StubKms(pair, KeySpec.ECC_NIST_EDWARDS25519, KeyUsageType.ENCRYPT_DECRYPT,
                        KeyState.ENABLED, true, List.of(SigningAlgorithmSpec.ED25519_SHA_512),
                        SigningAlgorithmSpec.ED25519_SHA_512, false, 0, new AtomicInteger()),
                KEY_ARN, "bad-usage", 2, 0L));

        // 5. Wrong signingAlgorithm (only ED25519_PH_SHA_512) rejected at startup.
        assertThrows(IllegalStateException.class, () -> new AwsKmsSigningClient(
                new StubKms(pair, KeySpec.ECC_NIST_EDWARDS25519, KeyUsageType.SIGN_VERIFY,
                        KeyState.ENABLED, true, List.of(SigningAlgorithmSpec.ED25519_PH_SHA_512),
                        SigningAlgorithmSpec.ED25519_PH_SHA_512, false, 0, new AtomicInteger()),
                KEY_ARN, "bad-alg", 2, 0L));

        // 6. Disabled key rejected at startup.
        assertThrows(IllegalStateException.class, () -> new AwsKmsSigningClient(
                new StubKms(pair, KeySpec.ECC_NIST_EDWARDS25519, KeyUsageType.SIGN_VERIFY,
                        KeyState.DISABLED, false, List.of(SigningAlgorithmSpec.ED25519_SHA_512),
                        SigningAlgorithmSpec.ED25519_SHA_512, false, 0, new AtomicInteger()),
                KEY_ARN, "disabled", 2, 0L));

        // 7. Invalid signature returned by KMS fails closed at self-test.
        assertThrows(IllegalStateException.class, () -> new AwsKmsSigningClient(
                new StubKms(pair, KeySpec.ECC_NIST_EDWARDS25519, KeyUsageType.SIGN_VERIFY,
                        KeyState.ENABLED, true, List.of(SigningAlgorithmSpec.ED25519_SHA_512),
                        SigningAlgorithmSpec.ED25519_SHA_512, true, 0, new AtomicInteger()),
                KEY_ARN, "bad-sig", 2, 0L));

        // 8. Transient throttling retries (bounded) and succeeds when KMS recovers.
        AtomicInteger throttleCalls = new AtomicInteger();
        AwsKmsSigningClient retryClient = new AwsKmsSigningClient(
                new StubKms(pair, KeySpec.ECC_NIST_EDWARDS25519, KeyUsageType.SIGN_VERIFY,
                        KeyState.ENABLED, true, List.of(SigningAlgorithmSpec.ED25519_SHA_512),
                        SigningAlgorithmSpec.ED25519_SHA_512, false, 2, throttleCalls),
                KEY_ARN, "throttle-ok", 3, 0L);
        assertTrue(GatewaySigner.verifyEd25519(pubB64, msg, retryClient.sign(msg)));

        // 9. Persistent throttling exceeds bound and fails closed (no software fallback).
        AtomicInteger exhaustCalls = new AtomicInteger();
        assertThrows(IllegalStateException.class, () -> new AwsKmsSigningClient(
                new StubKms(pair, KeySpec.ECC_NIST_EDWARDS25519, KeyUsageType.SIGN_VERIFY,
                        KeyState.ENABLED, true, List.of(SigningAlgorithmSpec.ED25519_SHA_512),
                        SigningAlgorithmSpec.ED25519_SHA_512, false, 10, exhaustCalls),
                KEY_ARN, "throttle-fail", 3, 0L));
        assertEquals(3, exhaustCalls.get());

        // 10. Payload > 4096 bytes explicitly rejected (no silent truncation / pre-hash switch).
        assertThrows(IllegalArgumentException.class, () -> signer.sign(new byte[4097]));
        assertThrows(IllegalArgumentException.class, () -> signer.sign(new byte[0]));

        // 11. Identical gateway and backend signing keys rejected by GatewayProductionConfigValidator.
        GatewayProductionConfigValidator sameKey = new GatewayProductionConfigValidator(
                true, "postgres", false, false, true,
                "https://cloud.trustrail.example", pubB64, "trustrail-prod", "tenant-prod",
                "exec-1", "rev-2", 30, "need", true,
                true, false, "", "", "", "", null,
                "production", null, "aws-kms", true, signer);
        assertTrue(sameKey.collectViolations().stream()
                .anyMatch(m -> m.contains("must differ from TrustRail Cloud decision signing key")));
    }

    private static final class StubKms implements AwsKmsSigningClient.KmsOperations {
        private final KeyPair pair;
        private final KeySpec spec;
        private final KeyUsageType usage;
        private final KeyState state;
        private final boolean enabled;
        private final List<SigningAlgorithmSpec> advertised;
        private final SigningAlgorithmSpec returnedAlg;
        private final boolean corruptSig;
        private final int throttleFailures;
        private final AtomicInteger signCalls;

        StubKms(KeyPair pair, KeySpec spec, KeyUsageType usage, KeyState state, boolean enabled,
                List<SigningAlgorithmSpec> advertised, SigningAlgorithmSpec returnedAlg,
                boolean corruptSig, int throttleFailures, AtomicInteger signCalls) {
            this.pair = pair;
            this.spec = spec;
            this.usage = usage;
            this.state = state;
            this.enabled = enabled;
            this.advertised = advertised;
            this.returnedAlg = returnedAlg;
            this.corruptSig = corruptSig;
            this.throttleFailures = throttleFailures;
            this.signCalls = signCalls;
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
            int attempt = signCalls.incrementAndGet();
            if (attempt <= throttleFailures) {
                throw AwsServiceException.builder()
                        .statusCode(429)
                        .awsErrorDetails(AwsErrorDetails.builder().errorCode("ThrottlingException").build())
                        .message("Rate exceeded")
                        .build();
            }
            try {
                byte[] sigBytes;
                if (corruptSig) {
                    sigBytes = new byte[64];
                } else {
                    Signature s = Signature.getInstance("Ed25519");
                    s.initSign(pair.getPrivate());
                    s.update(request.message().asByteArray());
                    sigBytes = s.sign();
                }
                return SignResponse.builder()
                        .keyId(request.keyId())
                        .signingAlgorithm(returnedAlg)
                        .signature(SdkBytes.fromByteArray(sigBytes))
                        .build();
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        }
    }
}
