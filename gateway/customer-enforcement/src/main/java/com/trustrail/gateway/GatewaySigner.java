package com.trustrail.gateway;

import java.nio.charset.StandardCharsets;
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

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

/**
 * Software Ed25519 co-signing provider backed by environment-supplied PKCS#8 /
 * X.509 keys (or an ephemeral key when {@code allow-ephemeral-signing-key=true}).
 * Held exclusively in the customer environment so TrustRail Cloud signing-key
 * compromise alone cannot mint executable authorizations beyond local ceilings.
 * Fails closed on missing keys or mismatched public/private key pairs.
 *
 * <p>For production high-assurance deployments requiring non-exportable keys,
 * set {@code trustrail.gateway.signing.provider=kms} (or {@code hsm}),
 * {@code trustrail.gateway.signing.require-hardware-backed=true}, and register
 * an {@link ExternalKmsGatewaySigner} bean.
 */
@Component
@ConditionalOnProperty(name = "trustrail.gateway.signing.provider", havingValue = "env", matchIfMissing = true)
public class GatewaySigner implements GatewaySigningProvider {

    private final PrivateKey privateKey;
    private final PublicKey publicKey;
    private final String keyId;
    private final boolean ephemeral;

    @Autowired
    public GatewaySigner(
            @Value("${trustrail.gateway.local-signing-key-pkcs8-base64:}") String privateKeyBase64,
            @Value("${trustrail.gateway.local-signing-key-public-x509-base64:}") String publicKeyBase64,
            @Value("${trustrail.gateway.local-signing-key-id:gateway-local-v1}") String keyId,
            @Value("${trustrail.gateway.allow-ephemeral-signing-key:false}") boolean allowEphemeral) {
        try {
            if (privateKeyBase64 == null || privateKeyBase64.isBlank()) {
                if (!allowEphemeral) {
                    throw new IllegalStateException(
                            "Gateway local Ed25519 signing key is required (failing closed). "
                                    + "Configure GATEWAY_LOCAL_SIGNING_KEY_PKCS8_BASE64 / PUBLIC_KEY_X509_BASE64 "
                                    + "or set allow-ephemeral-signing-key=true only for local dev/test.");
                }
                KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
                this.privateKey = pair.getPrivate();
                this.publicKey = pair.getPublic();
                this.keyId = "gateway-ephemeral-" + UUID.randomUUID();
                this.ephemeral = true;
            } else {
                if (publicKeyBase64 == null || publicKeyBase64.isBlank()) {
                    throw new IllegalArgumentException(
                            "Gateway local public key is required when private key is configured");
                }
                if (keyId == null || keyId.isBlank()) {
                    throw new IllegalArgumentException("Gateway local signing key ID is required");
                }
                this.privateKey = KeyFactory.getInstance("Ed25519")
                        .generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(privateKeyBase64)));
                this.publicKey = KeyFactory.getInstance("Ed25519")
                        .generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(publicKeyBase64)));
                this.keyId = keyId.trim();
                this.ephemeral = false;

                // Self-check that configured private and public keys form a valid Ed25519 pair.
                byte[] probe = "TrustRail Gateway Ed25519 key-pair check".getBytes(StandardCharsets.US_ASCII);
                String sig = sign(probe);
                if (!verifyEd25519(publicKeyX509Base64(), probe, sig)) {
                    throw new IllegalArgumentException("Configured gateway Ed25519 public and private keys do not match");
                }
            }
        } catch (IllegalStateException | IllegalArgumentException exception) {
            throw exception;
        } catch (Exception exception) {
            throw new IllegalStateException("Failed to initialize customer gateway Ed25519 signer", exception);
        }
    }

    @Override
    public String keyId() {
        return keyId;
    }

    @Override
    public String publicKeyX509Base64() {
        return Base64.getEncoder().encodeToString(publicKey.getEncoded());
    }

    @Override
    public String sign(byte[] payload) {
        try {
            Signature signer = Signature.getInstance("Ed25519");
            signer.initSign(privateKey);
            signer.update(payload);
            return Base64.getUrlEncoder().withoutPadding().encodeToString(signer.sign());
        } catch (Exception exception) {
            throw new IllegalStateException("Failed to co-sign execution receipt", exception);
        }
    }

    @Override
    public boolean isHardwareBacked() {
        return false;
    }

    @Override
    public boolean isEphemeral() {
        return ephemeral;
    }

    public static boolean verifyEd25519(String publicKeyX509Base64, byte[] payload, String signatureBase64Url) {
        try {
            PublicKey key = KeyFactory.getInstance("Ed25519")
                    .generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(publicKeyX509Base64)));
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(key);
            verifier.update(payload);
            return verifier.verify(Base64.getUrlDecoder().decode(signatureBase64Url));
        } catch (Exception exception) {
            return false;
        }
    }
}
