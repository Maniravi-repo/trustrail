package com.trustrail.api.authorization;

import jakarta.annotation.PreDestroy;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

/**
 * TrustRail Cloud AWS KMS Ed25519 {@link DecisionSigner}
 * ({@code ECC_NIST_EDWARDS25519}, {@code ED25519_SHA_512}, {@code MessageType.RAW}).
 * Activated when {@code trustrail.authorization.signing.provider=aws-kms}.
 */
@Component
@ConditionalOnProperty(name = "trustrail.authorization.signing.provider", havingValue = "aws-kms")
public class AwsKmsDecisionSigner implements DecisionSigner {

    private final AwsKmsSigningClient client;

    @Autowired
    public AwsKmsDecisionSigner(
            @Value("${trustrail.authorization.signing.aws-kms.key-arn:}") String keyArn,
            @Value("${trustrail.authorization.signing.aws-kms.region:}") String region,
            @Value("${trustrail.authorization.signing-key-id:}") String logicalKeyId,
            @Value("${trustrail.authorization.signing.aws-kms.assume-role-arn:}") String assumeRoleArn,
            @Value("${trustrail.authorization.signing.aws-kms.external-id:}") String externalId) {
        this(new AwsKmsSigningClient(keyArn, region, logicalKeyId, assumeRoleArn, externalId));
    }

    AwsKmsDecisionSigner(AwsKmsSigningClient client) {
        this.client = client;
    }

    @Override
    public String keyId() {
        return client.keyId();
    }

    String keyArnOrId() {
        return client.keyArnOrId();
    }

    @Override
    public String publicKeyX509Base64() {
        return client.publicKeyX509Base64();
    }

    @Override
    public String sign(byte[] payload) {
        return client.sign(payload);
    }

    @Override
    public boolean verify(byte[] payload, String signatureBase64Url) {
        return client.verify(payload, signatureBase64Url);
    }

    @Override
    public boolean isHardwareBacked() {
        return true;
    }

    @Override
    public boolean isEphemeral() {
        return false;
    }

    @PreDestroy
    public void close() {
        client.close();
    }
}
