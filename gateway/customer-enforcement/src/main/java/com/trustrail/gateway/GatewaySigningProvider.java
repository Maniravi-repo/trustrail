package com.trustrail.gateway;

/**
 * Abstraction for the customer-owned Ed25519 co-signing root.
 *
 * <p>Local/sandbox runs use {@link GatewaySigner} with software keys. Production
 * deployments should supply an HSM/KMS-backed implementation extending
 * {@link ExternalKmsGatewaySigner} so private key bytes never enter JVM heap memory.
 */
public interface GatewaySigningProvider {

    String keyId();

    String publicKeyX509Base64();

    String sign(byte[] payload);

    /**
     * Returns {@code true} when signing executes inside an HSM or managed KMS
     * without exporting private key material to the application process.
     */
    default boolean isHardwareBacked() {
        return false;
    }

    /**
     * Returns {@code true} when an ephemeral key was generated in memory for
     * development/testing. Production startup rejects ephemeral providers.
     */
    default boolean isEphemeral() {
        return false;
    }
}
