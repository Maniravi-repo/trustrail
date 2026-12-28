package com.trustrail.api.authorization;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

import org.junit.jupiter.api.Test;

class TenantDecisionSignerResolverTest {

    @Test
    void isolatesTenantSignersFailsClosedAndRejectsDuplicateKeyArns() {
        DecisionSigner shared = stubSigner("shared-key");
        DecisionSigner signerA = stubSigner("tenant-a-key");
        DecisionSigner signerB = stubSigner("tenant-b-key");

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
        assertThrows(IllegalStateException.class, () -> strict.resolveForTenant(unmapped));
        assertThrows(IllegalArgumentException.class, () -> strict.resolveForTenant(null));
        assertEquals(3, strict.allSigners().size());

        // 2. Non-strict mode: unmapped falls back to default signer; mapped tenants still stay isolated.
        TenantDecisionSignerResolver permissive = new TenantDecisionSignerResolver(
                shared, configs, false,
                cfg -> cfg.keyArn().endsWith("/a") ? signerA : signerB);
        assertSame(signerA, permissive.resolveForTenant(tenantA));
        assertSame(shared, permissive.resolveForTenant(unmapped));

        // 3. Duplicate keyArn across two tenants MUST fail startup.
        Map<UUID, TenantDecisionSignerResolver.TenantKeyConfig> dup = new LinkedHashMap<>();
        dup.put(tenantA, new TenantDecisionSignerResolver.TenantKeyConfig(
                "arn:aws:kms:us-east-1:111111111111:key/same", "us-east-1", "k1", "", ""));
        dup.put(tenantB, new TenantDecisionSignerResolver.TenantKeyConfig(
                "arn:aws:kms:us-east-1:111111111111:key/same", "us-east-1", "k2", "", ""));
        assertTrue(assertThrows(IllegalStateException.class,
                () -> new TenantDecisionSignerResolver(shared, dup, true, cfg -> signerA))
                .getMessage().contains("Duplicate KMS keyArn"));

        // 4. assumeRoleArn without externalId MUST fail startup.
        Map<UUID, TenantDecisionSignerResolver.TenantKeyConfig> noExt = Map.of(
                tenantA, new TenantDecisionSignerResolver.TenantKeyConfig(
                        "arn:aws:kms:us-east-1:111111111111:key/a", "us-east-1", "k1",
                        "arn:aws:iam::111111111111:role/trustrail-a", ""));
        assertTrue(assertThrows(IllegalStateException.class,
                () -> new TenantDecisionSignerResolver(shared, noExt, true, cfg -> signerA))
                .getMessage().contains("externalId"));
    }

    private static DecisionSigner stubSigner(String keyId) {
        return new DecisionSigner() {
            @Override public String keyId() { return keyId; }
            @Override public String publicKeyX509Base64() { return "pub-" + keyId; }
            @Override public String sign(byte[] payload) { return "sig-" + keyId; }
            @Override public boolean verify(byte[] payload, String sig) { return ("sig-" + keyId).equals(sig); }
            @Override public boolean isHardwareBacked() { return true; }
            @Override public boolean isEphemeral() { return false; }
        };
    }
}
