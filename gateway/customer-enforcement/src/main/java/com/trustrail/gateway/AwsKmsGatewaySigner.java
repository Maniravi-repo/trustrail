package com.trustrail.gateway;

import jakarta.annotation.PreDestroy;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

/**
 * Customer-side AWS KMS Ed25519 co-signing provider ({@code ECC_NIST_EDWARDS25519},
 * {@code ED25519_SHA_512}, {@code MessageType.RAW}). Used for both Stage 2 (sandbox)
 * and Stage 3 (customer-owned KMS key using customer workload IAM identity).
 * TrustRail Cloud must never hold {@code sts:AssumeRole} access to this key.
 */
@Component
@ConditionalOnProperty(name = "trustrail.gateway.signing.provider", havingValue = "aws-kms")
public class AwsKmsGatewaySigner extends ExternalKmsGatewaySigner {

    private final AwsKmsSigningClient client;

    @Autowired
    public AwsKmsGatewaySigner(
            @Value("${trustrail.gateway.signing.aws-kms.key-arn:}") String keyArn,
            @Value("${trustrail.gateway.signing.aws-kms.region:}") String region,
            @Value("${trustrail.gateway.signing.aws-kms.key-id:}") String logicalKeyId) {
        this(new AwsKmsSigningClient(keyArn, region, logicalKeyId));
    }

    AwsKmsGatewaySigner(AwsKmsSigningClient client) {
        super(client.keyId(), client.publicKeyX509Base64());
        this.client = client;
    }

    @Override
    public String sign(byte[] payload) {
        return client.sign(payload);
    }

    @PreDestroy
    public void close() {
        client.close();
    }
}
