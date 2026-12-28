package com.trustrail.gateway;

import java.nio.charset.StandardCharsets;

/**
 * Reference base class for hardware-backed HSM / KMS Ed25519 co-signers
 * (e.g., AWS KMS, GCP Cloud KMS, Azure Managed HSM, or PKCS#11 HSM).
 *
 * <p>Private key material must never be loaded into JVM memory. Concrete
 * subclasses implement {@link #sign(byte[])} by invoking the external HSM/KMS
 * signing API and should invoke {@link #verifySelfTest()} at startup to confirm
 * the remote key matches {@link #publicKeyX509Base64()}.
 */
public abstract class ExternalKmsGatewaySigner implements GatewaySigningProvider {

    private final String keyId;
    private final String publicKeyX509Base64;

    protected ExternalKmsGatewaySigner(String keyId, String publicKeyX509Base64) {
        if (keyId == null || keyId.isBlank()) {
            throw new IllegalArgumentException("HSM/KMS signing keyId is required");
        }
        if (publicKeyX509Base64 == null || publicKeyX509Base64.isBlank()) {
            throw new IllegalArgumentException("HSM/KMS X.509 public key is required");
        }
        this.keyId = keyId.trim();
        this.publicKeyX509Base64 = publicKeyX509Base64.trim();
    }

    @Override
    public String keyId() {
        return keyId;
    }

    @Override
    public String publicKeyX509Base64() {
        return publicKeyX509Base64;
    }

    @Override
    public boolean isHardwareBacked() {
        return true;
    }

    @Override
    public boolean isEphemeral() {
        return false;
    }

    /**
     * Verifies via the external HSM/KMS that the remote private key matches the
     * configured Ed25519 X.509 public key.
     */
    public void verifySelfTest() {
        byte[] probe = "TrustRail HSM/KMS Ed25519 self-test".getBytes(StandardCharsets.US_ASCII);
        String signature = sign(probe);
        if (!GatewaySigner.verifyEd25519(publicKeyX509Base64, probe, signature)) {
            throw new IllegalStateException(
                    "External HSM/KMS key self-test failed for keyId=" + keyId);
        }
    }
}
