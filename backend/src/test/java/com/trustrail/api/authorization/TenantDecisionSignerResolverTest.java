package com.trustrail.api.authorization;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.services.kms.model.DescribeKeyRequest;
import software.amazon.awssdk.services.kms.model.DescribeKeyResponse;
import software.amazon.awssdk.services.kms.model.GetPublicKeyRequest;
import software.amazon.awssdk.services.kms.model.GetPublicKeyResponse;
import software.amazon.awssdk.services.kms.model.KeyMetadata;
import software.amazon.awssdk.services.kms.model.KeySpec;
import software.amazon.awssdk.services.kms.model.KeyState;
import software.amazon.awssdk.services.kms.model.KeyUsageType;
import software.amazon.awssdk.services.kms.model.SignRequest;
import software.amazon.awssdk.services.kms.model.SignResponse;
import software.amazon.awssdk.services.kms.model.SigningAlgorithmSpec;

class TenantDecisionSignerResolverTest {

    @Test
    void isolatesTenantSignersFailsClosedAndRejectsAllDuplicateKeyConditions() throws Exception {
        DecisionSigner shared = stubSigner("shared-key", "pub-shared");
        DecisionSigner signerA = stubSigner("tenant-a-key", "pub-a");
        DecisionSigner signerB = stubSigner("tenant-b-key", "pub-b");

        UUID tenantA = UUID.randomUUID();
        UUID tenantB = UUID.randomUUID();
        UUID unmapped = UUID.randomUUID();

        Map<UUID, TenantDecisionSignerResolver.TenantKeyConfig> configs = new LinkedHashMap<>();
        configs.put(tenantA, new TenantDecisionSignerResolver.TenantKeyConfig(
                "arn:aws:kms:us-east-1:111111111111:key/a", "us-east-1", "tenant-a-key",
                "arn:aws:iam::111111111111:role/trustrail-a", "ext-id-tenant-a-0001"));
        configs.put(tenantB, new TenantDecisionSignerResolver.TenantKeyConfig(
                "arn:aws:kms:us-east-1:222222222222:key/b", "us-east-1", "tenant-b-key",
                "arn:aws:iam::222222222222:role/trustrail-b", "ext-id-tenant-b-0002"));

        // 1. Strict isolation mode: A -> A, B -> B, unmapped -> fails closed (no shared fallback).
        TenantDecisionSignerResolver strict = new TenantDecisionSignerResolver(
                shared, configs, true,
                cfg -> cfg.keyArn().endsWith("/a") ? signerA : signerB);
        assertSame(signerA, strict.resolveForTenant(tenantA));
        assertSame(signerB, strict.resolveForTenant(tenantB));
        assertEquals(2, strict.tenantSignerCount());
        assertThrows(IllegalStateException.class, () -> strict.resolveForTenant(unmapped));
        assertThrows(IllegalArgumentException.class, () -> strict.resolveForTenant(null));
        assertEquals(3, strict.allSigners().size());
        // verifyTenantsCovered passes when all active tenants have keys, fails when any lacks one.
        strict.verifyTenantsCovered(List.of(tenantA, tenantB));
        assertTrue(assertThrows(IllegalStateException.class,
                () -> strict.verifyTenantsCovered(List.of(tenantA, tenantB, unmapped)))
                .getMessage().contains(unmapped.toString()));

        // 2. Empty tenant mapping with requireTenantIsolatedKeys=true MUST fail startup.
        assertTrue(assertThrows(IllegalStateException.class,
                () -> new TenantDecisionSignerResolver(shared, Map.of(), true, cfg -> signerA))
                .getMessage().contains("at least one dedicated tenant KMS key"));

        // 3. Non-strict mode: unmapped falls back to default signer; mapped tenants still stay isolated.
        TenantDecisionSignerResolver permissive = new TenantDecisionSignerResolver(
                shared, configs, false,
                cfg -> cfg.keyArn().endsWith("/a") ? signerA : signerB);
        assertSame(signerA, permissive.resolveForTenant(tenantA));
        assertSame(shared, permissive.resolveForTenant(unmapped));

        // 4. Tenant-to-tenant duplicate keyArn MUST fail startup.
        Map<UUID, TenantDecisionSignerResolver.TenantKeyConfig> dupArn = new LinkedHashMap<>();
        dupArn.put(tenantA, new TenantDecisionSignerResolver.TenantKeyConfig(
                "arn:aws:kms:us-east-1:111111111111:key/same", "us-east-1", "k1", "", ""));
        dupArn.put(tenantB, new TenantDecisionSignerResolver.TenantKeyConfig(
                "arn:aws:kms:us-east-1:111111111111:key/same", "us-east-1", "k2", "", ""));
        assertTrue(assertThrows(IllegalStateException.class,
                () -> new TenantDecisionSignerResolver(shared, dupArn, true, cfg -> signerA))
                .getMessage().contains("Duplicate KMS keyArn"));

        // 5. Default-to-tenant duplicate keyArn (via AwsKmsDecisionSigner default) MUST fail startup.
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        String defaultArn = "arn:aws:kms:us-east-1:999999999999:key/default";
        AwsKmsDecisionSigner awsDefault = mockAwsSigner(pair, defaultArn, "aws-default-k1");
        Map<UUID, TenantDecisionSignerResolver.TenantKeyConfig> dupDefaultArn = Map.of(
                tenantA, new TenantDecisionSignerResolver.TenantKeyConfig(
                        defaultArn, "us-east-1", "tenant-a-key", "", ""));
        assertTrue(assertThrows(IllegalStateException.class,
                () -> new TenantDecisionSignerResolver(awsDefault, dupDefaultArn, true, cfg -> signerA))
                .getMessage().contains("Duplicate KMS keyArn"));

        // 6. Default-to-tenant duplicate underlying public key MUST fail startup.
        assertTrue(assertThrows(IllegalStateException.class,
                () -> new TenantDecisionSignerResolver(shared, configs, true,
                        cfg -> stubSigner(cfg.keyId(), "pub-shared")))
                .getMessage().contains("Duplicate signing public key"));

        // 7. Tenant-to-tenant duplicate underlying public key MUST fail startup.
        assertTrue(assertThrows(IllegalStateException.class,
                () -> new TenantDecisionSignerResolver(shared, configs, true,
                        cfg -> stubSigner(cfg.keyId(), "pub-same-underlying")))
                .getMessage().contains("Duplicate signing public key"));

        // 8. Default-to-tenant & tenant-to-tenant duplicate logical keyId MUST fail startup.
        assertTrue(assertThrows(IllegalStateException.class,
                () -> new TenantDecisionSignerResolver(shared, configs, true,
                        cfg -> stubSigner("shared-key", "pub-" + cfg.keyId())))
                .getMessage().contains("Duplicate signing keyId"));
        assertTrue(assertThrows(IllegalStateException.class,
                () -> new TenantDecisionSignerResolver(shared, configs, true,
                        cfg -> stubSigner("same-kid", "pub-" + cfg.keyId())))
                .getMessage().contains("Duplicate signing keyId"));

        // 9. assumeRoleArn without externalId MUST fail startup.
        Map<UUID, TenantDecisionSignerResolver.TenantKeyConfig> noExt = Map.of(
                tenantA, new TenantDecisionSignerResolver.TenantKeyConfig(
                        "arn:aws:kms:us-east-1:111111111111:key/a", "us-east-1", "k1",
                        "arn:aws:iam::111111111111:role/trustrail-a", ""));
        assertTrue(assertThrows(IllegalStateException.class,
                () -> new TenantDecisionSignerResolver(shared, noExt, true, cfg -> signerA))
                .getMessage().contains("externalId"));
    }

    private static AwsKmsDecisionSigner mockAwsSigner(KeyPair pair, String keyArn, String keyId) {
        return new AwsKmsDecisionSigner(new AwsKmsSigningClient(
                new AwsKmsSigningClient.KmsOperations() {
                    @Override
                    public DescribeKeyResponse describeKey(DescribeKeyRequest request) {
                        return DescribeKeyResponse.builder().keyMetadata(KeyMetadata.builder()
                                .keyId(keyArn)
                                .keySpec(KeySpec.ECC_NIST_EDWARDS25519)
                                .keyUsage(KeyUsageType.SIGN_VERIFY)
                                .keyState(KeyState.ENABLED)
                                .enabled(true)
                                .signingAlgorithms(List.of(SigningAlgorithmSpec.ED25519_SHA_512))
                                .build()).build();
                    }

                    @Override
                    public GetPublicKeyResponse getPublicKey(GetPublicKeyRequest request) {
                        return GetPublicKeyResponse.builder()
                                .keyId(keyArn)
                                .keySpec(KeySpec.ECC_NIST_EDWARDS25519)
                                .keyUsage(KeyUsageType.SIGN_VERIFY)
                                .signingAlgorithms(List.of(SigningAlgorithmSpec.ED25519_SHA_512))
                                .publicKey(SdkBytes.fromByteArray(pair.getPublic().getEncoded()))
                                .build();
                    }

                    @Override
                    public SignResponse sign(SignRequest request) {
                        try {
                            Signature s = Signature.getInstance("Ed25519");
                            s.initSign(pair.getPrivate());
                            s.update(request.message().asByteArray());
                            return SignResponse.builder()
                                    .keyId(keyArn)
                                    .signingAlgorithm(SigningAlgorithmSpec.ED25519_SHA_512)
                                    .signature(SdkBytes.fromByteArray(s.sign()))
                                    .build();
                        } catch (Exception e) {
                            throw new RuntimeException(e);
                        }
                    }
                },
                keyArn, keyId, 1, 0L));
    }

    private static DecisionSigner stubSigner(String keyId, String pubKey) {
        return new DecisionSigner() {
            @Override public String keyId() { return keyId; }
            @Override public String publicKeyX509Base64() { return pubKey; }
            @Override public String sign(byte[] payload) { return "sig-" + keyId; }
            @Override public boolean verify(byte[] payload, String sig) { return ("sig-" + keyId).equals(sig); }
            @Override public boolean isHardwareBacked() { return true; }
            @Override public boolean isEphemeral() { return false; }
        };
    }
}
