package com.trustrail.api.authorization;

/**
 * Abstraction for asymmetric signing of authorization tokens and decision receipts.
 * Local development uses an in-memory Ed25519 key pair; hosted deployments should
 * provide a KMS/HSM-backed implementation without changing decision services.
 */
public interface DecisionSigner {
    String keyId();

    String publicKeyX509Base64();

    String sign(byte[] payload);

    boolean verify(byte[] payload, String signatureBase64Url);

    /**
     * True when the signing private key is protected by an HSM/KMS and never
     * held in JVM heap memory.
     */
    default boolean isHardwareBacked() {
        return false;
    }

    /**
     * True when an ephemeral in-memory key was generated for local development.
     * Production startup rejects ephemeral signers.
     */
    default boolean isEphemeral() {
        return false;
    }
}
