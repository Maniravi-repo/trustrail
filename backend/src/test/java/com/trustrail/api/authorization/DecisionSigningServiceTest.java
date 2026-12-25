package com.trustrail.api.authorization;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Base64;

import org.junit.jupiter.api.Test;

class DecisionSigningServiceTest {

    @Test
    void signsAndVerifiesEd25519PayloadAndRejectsTampering() {
        DecisionSigningService signer = new DecisionSigningService("", "", "ignored");
        byte[] payload = "{\"decision\":\"ALLOW\"}".getBytes(StandardCharsets.UTF_8);

        String signature = signer.sign(payload);

        assertTrue(signer.keyId().startsWith("local-ephemeral-"));
        assertTrue(signer.verify(payload, signature));
        assertTrue(DecisionSigningService.verifyEd25519(signer.publicKeyX509Base64(), payload, signature));
        assertFalse(signer.verify("{\"decision\":\"DENY\"}".getBytes(StandardCharsets.UTF_8), signature));
        assertFalse(DecisionSigningService.verifyEd25519(signer.publicKeyX509Base64(), payload, "not-valid-b64!!"));
    }

    @Test
    void rejectsSignatureVerifiedWithDifferentKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("Ed25519");
        KeyPair pairA = generator.generateKeyPair();
        KeyPair pairB = generator.generateKeyPair();

        DecisionSigningService signerA = new DecisionSigningService(
                Base64.getEncoder().encodeToString(pairA.getPrivate().getEncoded()),
                Base64.getEncoder().encodeToString(pairA.getPublic().getEncoded()),
                "key-a");
        DecisionSigningService signerB = new DecisionSigningService(
                Base64.getEncoder().encodeToString(pairB.getPrivate().getEncoded()),
                Base64.getEncoder().encodeToString(pairB.getPublic().getEncoded()),
                "key-b");

        byte[] payload = "trustrail-receipt".getBytes(StandardCharsets.UTF_8);
        String sigA = signerA.sign(payload);

        assertEquals("key-a", signerA.keyId());
        assertTrue(DecisionSigningService.verifyEd25519(signerA.publicKeyX509Base64(), payload, sigA));
        assertFalse(DecisionSigningService.verifyEd25519(signerB.publicKeyX509Base64(), payload, sigA));
    }
}
