package com.trustrail.api.authorization;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.UUID;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

/**
 * Software Ed25519 decision signer intended for local development and tests.
 * Gated on {@code trustrail.authorization.signing.provider=env} (default).
 * Production deployments should select {@code provider=aws-kms} ({@link AwsKmsDecisionSigner}).
 */
@Component
@ConditionalOnProperty(name = "trustrail.authorization.signing.provider", havingValue = "env", matchIfMissing = true)
public class DecisionSigningService implements DecisionSigner {

    private static final Logger LOGGER = LoggerFactory.getLogger(DecisionSigningService.class);
    private final PrivateKey privateKey;
    private final PublicKey publicKey;
    private final String keyId;
    private final boolean ephemeral;

    public DecisionSigningService(
            @Value("${trustrail.authorization.signing-key-pkcs8-base64:}") String privateKeyBase64,
            @Value("${trustrail.authorization.signing-key-public-x509-base64:}") String publicKeyBase64,
            @Value("${trustrail.authorization.signing-key-id:local-ephemeral-v1}") String keyId) {
        try {
            if (privateKeyBase64 == null || privateKeyBase64.isBlank()) {
                KeyPairGenerator generator = KeyPairGenerator.getInstance("Ed25519");
                KeyPair pair = generator.generateKeyPair();
                this.privateKey = pair.getPrivate();
                this.publicKey = pair.getPublic();
                this.keyId = "local-ephemeral-" + UUID.randomUUID();
                this.ephemeral = true;
                LOGGER.warn("No decision signing key configured; using an ephemeral local key. Configure a managed Ed25519 key outside local development.");
            } else {
                if (publicKeyBase64 == null || publicKeyBase64.isBlank()) {
                    throw new IllegalArgumentException("A matching X.509 public key is required with a configured private key");
                }
                byte[] encoded = Base64.getDecoder().decode(privateKeyBase64);
                this.privateKey = KeyFactory.getInstance("Ed25519")
                        .generatePrivate(new PKCS8EncodedKeySpec(encoded));
                this.publicKey = KeyFactory.getInstance("Ed25519")
                        .generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(publicKeyBase64)));
                if (keyId == null || keyId.isBlank()) {
                    throw new IllegalArgumentException("The decision signing key ID is required");
                }
                this.keyId = keyId;
                this.ephemeral = false;
                byte[] probe = "TrustRail Ed25519 key-pair check".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
                Signature checker = Signature.getInstance("Ed25519");
                checker.initSign(privateKey);
                checker.update(probe);
                byte[] signature = checker.sign();
                checker.initVerify(publicKey);
                checker.update(probe);
                if (!checker.verify(signature)) {
                    throw new IllegalArgumentException("Configured Ed25519 public and private keys do not match");
                }
            }
        } catch (Exception exception) {
            throw new IllegalStateException("Could not initialize the decision signing key", exception);
        }
    }

    public String sign(byte[] payload) {
        try {
            Signature signer = Signature.getInstance("Ed25519");
            signer.initSign(privateKey);
            signer.update(payload);
            return Base64.getUrlEncoder().withoutPadding().encodeToString(signer.sign());
        } catch (Exception exception) {
            throw new IllegalStateException("Could not sign authorization evidence", exception);
        }
    }

    public String keyId() {
        return keyId;
    }

    public String publicKeyX509Base64() {
        return Base64.getEncoder().encodeToString(publicKey.getEncoded());
    }

    public boolean verify(byte[] payload, String signatureBase64Url) {
        return verifyEd25519(publicKey, payload, signatureBase64Url);
    }

    @Override
    public boolean isEphemeral() {
        return ephemeral;
    }

    @Override
    public boolean isHardwareBacked() {
        return false;
    }

    public static boolean verifyEd25519(String publicKeyX509Base64, byte[] payload, String signatureBase64Url) {
        try {
            PublicKey key = KeyFactory.getInstance("Ed25519")
                    .generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(publicKeyX509Base64)));
            return verifyEd25519(key, payload, signatureBase64Url);
        } catch (Exception exception) {
            return false;
        }
    }

    private static boolean verifyEd25519(PublicKey key, byte[] payload, String signatureBase64Url) {
        try {
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(key);
            verifier.update(payload);
            return verifier.verify(Base64.getUrlDecoder().decode(signatureBase64Url));
        } catch (Exception exception) {
            return false;
        }
    }
}
