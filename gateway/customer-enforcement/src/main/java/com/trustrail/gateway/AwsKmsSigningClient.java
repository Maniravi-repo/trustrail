package com.trustrail.gateway;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.List;

import software.amazon.awssdk.auth.credentials.DefaultCredentialsProvider;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.core.exception.SdkServiceException;
import software.amazon.awssdk.http.urlconnection.UrlConnectionHttpClient;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.kms.KmsClient;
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

/**
 * AWS KMS Ed25519 signing client enforcing the exact standard Ed25519 contract:
 * <ul>
 *   <li>KeySpec: {@code ECC_NIST_EDWARDS25519}</li>
 *   <li>KeyUsage: {@code SIGN_VERIFY}</li>
 *   <li>SigningAlgorithm: {@code ED25519_SHA_512}</li>
 *   <li>MessageType: {@code RAW} (max 4,096 bytes; never mixed with ED25519_PH_SHA_512)</li>
 * </ul>
 * Fails closed on wrong key spec/usage/algorithm, disabled key, missing
 * credentials, throttling beyond bounded retries, or invalid returned signatures.
 * Never falls back to a local software key.
 */
public final class AwsKmsSigningClient {

    public static final KeySpec REQUIRED_KEY_SPEC = KeySpec.ECC_NIST_EDWARDS25519;
    public static final KeyUsageType REQUIRED_KEY_USAGE = KeyUsageType.SIGN_VERIFY;
    public static final SigningAlgorithmSpec REQUIRED_ALGORITHM = SigningAlgorithmSpec.ED25519_SHA_512;
    public static final MessageType REQUIRED_MESSAGE_TYPE = MessageType.RAW;
    public static final int MAX_RAW_PAYLOAD_BYTES = 4096;
    private static final int DEFAULT_MAX_ATTEMPTS = 3;

    /**
     * Minimal seam around AWS SDK {@link KmsClient} so adversarial tests can
     * exercise all metadata, throttling, credential, and signature invariants
     * deterministically without live AWS credentials.
     */
    interface KmsOperations extends AutoCloseable {
        DescribeKeyResponse describeKey(DescribeKeyRequest request);

        GetPublicKeyResponse getPublicKey(GetPublicKeyRequest request);

        SignResponse sign(SignRequest request);

        @Override
        default void close() { }
    }

    private final KmsOperations kms;
    private final String keyArnOrId;
    private final String keyId;
    private final String publicKeyX509Base64;
    private final int maxAttempts;
    private final long initialBackoffMillis;

    public AwsKmsSigningClient(String keyArnOrId, String region, String logicalKeyId) {
        this(buildSdkOperations(region), keyArnOrId, logicalKeyId, DEFAULT_MAX_ATTEMPTS, 50L);
    }

    AwsKmsSigningClient(
            KmsOperations kms,
            String keyArnOrId,
            String logicalKeyId,
            int maxAttempts,
            long initialBackoffMillis) {
        if (keyArnOrId == null || keyArnOrId.isBlank()) {
            throw new IllegalArgumentException("AWS KMS key ARN or ID is required");
        }
        this.kms = kms;
        this.keyArnOrId = keyArnOrId.trim();
        this.keyId = (logicalKeyId == null || logicalKeyId.isBlank()) ? this.keyArnOrId : logicalKeyId.trim();
        this.maxAttempts = Math.max(maxAttempts, 1);
        this.initialBackoffMillis = Math.max(initialBackoffMillis, 0L);

        validateMetadata();
        this.publicKeyX509Base64 = fetchAndValidatePublicKey();
        verifySelfTest();
    }

    public String keyId() {
        return keyId;
    }

    public String keyArnOrId() {
        return keyArnOrId;
    }

    public String publicKeyX509Base64() {
        return publicKeyX509Base64;
    }

    public String sign(byte[] payload) {
        if (payload == null || payload.length == 0) {
            throw new IllegalArgumentException("Signing payload must not be empty");
        }
        if (payload.length > MAX_RAW_PAYLOAD_BYTES) {
            throw new IllegalArgumentException(
                    "Payload exceeds AWS KMS Ed25519 RAW limit of " + MAX_RAW_PAYLOAD_BYTES + " bytes");
        }
        byte[] signatureBytes = signWithBoundedRetry(payload);
        String signatureB64Url = Base64.getUrlEncoder().withoutPadding().encodeToString(signatureBytes);
        if (!GatewaySigner.verifyEd25519(publicKeyX509Base64, payload, signatureB64Url)) {
            throw new IllegalStateException(
                    "AWS KMS returned an invalid Ed25519 signature for keyId=" + keyId + " (failing closed)");
        }
        return signatureB64Url;
    }

    public void verifySelfTest() {
        byte[] probe = "TrustRail AWS KMS Ed25519 self-test".getBytes(StandardCharsets.US_ASCII);
        sign(probe);
    }

    public void close() {
        try {
            kms.close();
        } catch (Exception ignored) {
            // best-effort SDK shutdown
        }
    }

    private void validateMetadata() {
        DescribeKeyResponse describe;
        try {
            describe = kms.describeKey(DescribeKeyRequest.builder().keyId(keyArnOrId).build());
        } catch (Exception exception) {
            throw new IllegalStateException(
                    "Failed to describe AWS KMS signing key " + keyArnOrId + " (failing closed)", exception);
        }
        KeyMetadata meta = describe.keyMetadata();
        if (meta == null) {
            throw new IllegalStateException("AWS KMS DescribeKey returned null metadata (failing closed)");
        }
        if (!Boolean.TRUE.equals(meta.enabled()) || meta.keyState() != KeyState.ENABLED) {
            throw new IllegalStateException(
                    "AWS KMS key is not ENABLED (state=" + meta.keyStateAsString() + ", failing closed)");
        }
        validateKeySpecUsageAndAlgorithm(meta.keySpec(), meta.keyUsage(), meta.signingAlgorithms(), "DescribeKey");
    }

    private String fetchAndValidatePublicKey() {
        GetPublicKeyResponse response;
        try {
            response = kms.getPublicKey(GetPublicKeyRequest.builder().keyId(keyArnOrId).build());
        } catch (Exception exception) {
            throw new IllegalStateException(
                    "Failed to retrieve AWS KMS public key for " + keyArnOrId + " (failing closed)", exception);
        }
        validateKeySpecUsageAndAlgorithm(
                response.keySpec(), response.keyUsage(), response.signingAlgorithms(), "GetPublicKey");
        if (response.publicKey() == null) {
            throw new IllegalStateException("AWS KMS GetPublicKey returned empty public key bytes");
        }
        return Base64.getEncoder().encodeToString(response.publicKey().asByteArray());
    }

    private static void validateKeySpecUsageAndAlgorithm(
            KeySpec spec,
            KeyUsageType usage,
            List<SigningAlgorithmSpec> algorithms,
            String source) {
        if (spec != REQUIRED_KEY_SPEC) {
            throw new IllegalStateException(
                    "AWS KMS " + source + " rejected keySpec=" + spec + "; required " + REQUIRED_KEY_SPEC);
        }
        if (usage != REQUIRED_KEY_USAGE) {
            throw new IllegalStateException(
                    "AWS KMS " + source + " rejected keyUsage=" + usage + "; required " + REQUIRED_KEY_USAGE);
        }
        if (algorithms == null || !algorithms.contains(REQUIRED_ALGORITHM)) {
            throw new IllegalStateException(
                    "AWS KMS " + source + " does not advertise required algorithm " + REQUIRED_ALGORITHM);
        }
    }

    private byte[] signWithBoundedRetry(byte[] payload) {
        SignRequest request = SignRequest.builder()
                .keyId(keyArnOrId)
                .signingAlgorithm(REQUIRED_ALGORITHM)
                .messageType(REQUIRED_MESSAGE_TYPE)
                .message(SdkBytes.fromByteArray(payload))
                .build();

        Exception lastError = null;
        for (int attempt = 1; attempt <= maxAttempts; attempt++) {
            try {
                SignResponse response = kms.sign(request);
                if (response == null || response.signingAlgorithm() != REQUIRED_ALGORITHM) {
                    throw new IllegalStateException(
                            "AWS KMS returned unexpected signingAlgorithm="
                                    + (response == null ? "null" : response.signingAlgorithmAsString()));
                }
                if (response.signature() == null) {
                    throw new IllegalStateException("AWS KMS Sign returned empty signature bytes");
                }
                return response.signature().asByteArray();
            } catch (IllegalStateException exception) {
                throw exception;
            } catch (Exception exception) {
                lastError = exception;
                if (!isRetryable(exception) || attempt == maxAttempts) {
                    break;
                }
                long delayMs = initialBackoffMillis * (1L << Math.min(attempt - 1, 5));
                if (delayMs > 0) {
                    try {
                        Thread.sleep(delayMs);
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                        throw new IllegalStateException("Interrupted during AWS KMS signing retry", interrupted);
                    }
                }
            }
        }
        throw new IllegalStateException(
                "AWS KMS signing failed for keyId=" + keyId + " (failing closed, no software fallback)", lastError);
    }

    private static boolean isRetryable(Exception exception) {
        if (exception instanceof SdkServiceException sse) {
            int code = sse.statusCode();
            if (code == 429 || code == 500 || code == 502 || code == 503 || code == 504) {
                return true;
            }
            if (sse instanceof software.amazon.awssdk.awscore.exception.AwsServiceException aws
                    && aws.awsErrorDetails() != null) {
                String errorCode = aws.awsErrorDetails().errorCode();
                return "ThrottlingException".equals(errorCode)
                        || "Throttling".equals(errorCode)
                        || "RequestLimitExceeded".equals(errorCode)
                        || "TooManyRequestsException".equals(errorCode);
            }
        }
        return false;
    }

    private static KmsOperations buildSdkOperations(String region) {
        if (region == null || region.isBlank()) {
            throw new IllegalArgumentException("AWS region is required for AWS KMS signing");
        }
        KmsClient sdk = KmsClient.builder()
                .region(Region.of(region.trim()))
                .credentialsProvider(DefaultCredentialsProvider.create())
                .httpClientBuilder(UrlConnectionHttpClient.builder()
                        .connectionTimeout(Duration.ofSeconds(3))
                        .socketTimeout(Duration.ofSeconds(5)))
                .build();
        return new KmsOperations() {
            @Override
            public DescribeKeyResponse describeKey(DescribeKeyRequest request) {
                return sdk.describeKey(request);
            }

            @Override
            public GetPublicKeyResponse getPublicKey(GetPublicKeyRequest request) {
                return sdk.getPublicKey(request);
            }

            @Override
            public SignResponse sign(SignRequest request) {
                return sdk.sign(request);
            }

            @Override
            public void close() {
                sdk.close();
            }
        };
    }
}
