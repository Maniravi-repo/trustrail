package com.trustrail.gateway;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

class BeneficiarySyncEnforcementTest {

    @TempDir
    Path tempDir;

    @Test
    void enforcesAllPhase4BeneficiaryInvariantsAndZeroConnectorCalls() throws Exception {
        KeyPair cloudPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        KeyPair gwPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        String cloudPub = Base64.getEncoder().encodeToString(cloudPair.getPublic().getEncoded());
        String gwPriv = Base64.getEncoder().encodeToString(gwPair.getPrivate().getEncoded());
        String gwPub = Base64.getEncoder().encodeToString(gwPair.getPublic().getEncoded());

        ObjectMapper om = new ObjectMapper();
        Path ledgerFile = tempDir.resolve("ben-ledger.json");
        AtomicInteger connectorCalls = new AtomicInteger();

        FinanceConnector countingConnector = new FinanceConnector() {
            @Override
            public GatewayModels.ExecutionOutcome execute(
                    String jti, String ref, BigDecimal amt, String ccy, String fp, String in, String sig) {
                connectorCalls.incrementAndGet();
                return new GatewayModels.ExecutionOutcome("SUCCEEDED", ref, "ok");
            }
            @Override
            public String queryStatus(String ref) { return "UNKNOWN"; }
        };
        CloudControlPlaneClient noopCloud = new CloudControlPlaneClient() {
            @Override public boolean isEnabled() { return false; }
            @Override public void consume(String t, String h, String g, String k) { }
            @Override public void confirm(String d, String r, String s, String k) { }
        };

        long now = Instant.now().getEpochSecond();
        long past = now - 60;
        long future = now + 3600;

        try (DurableExecutionLedger ledger = new DurableExecutionLedger(ledgerFile.toString(), true)) {
            DualRootEnforcer enforcer = buildEnforcer(ledger, countingConnector, noopCloud, om, gwPriv, gwPub, cloudPub);
            enforcer.applyRevocation(new GatewayModels.RevocationUpdateRequest("gw-1", "tenant-a", "mnd-1", 1, 1));

            // 1. Missing beneficiary state MUST fail closed (409) with 0 connector calls.
            GatewayModels.ExecutePaymentRequest missingStateReq = signedPaymentRequest(
                    cloudPair, om, "jti-missing-1", "sup-1", "ba-never-synced", "fp-v1", 1);
            assertEquals(HttpStatus.CONFLICT, assertThrows(ResponseStatusException.class,
                    () -> enforcer.verifyAndExecute(missingStateReq)).getStatusCode());
            assertEquals(0, connectorCalls.get());

            // 2. Forged signature, wrong kid, wrong tenant, and wrong gatewayId MUST be rejected.
            GatewayModels.BeneficiaryStatusUpdateRequest validRevoke = signUpdate(
                    cloudPair, "cloud-k1", "gw-1", "tenant-a", "sup-1", "ba-1", "fp-v1", 2, "REVOKED", 0L, now);
            assertEquals(HttpStatus.UNAUTHORIZED, assertThrows(ResponseStatusException.class,
                    () -> enforcer.applyBeneficiaryUpdate(new GatewayModels.BeneficiaryStatusUpdateRequest(
                            "gw-1", "tenant-a", "sup-1", "ba-1", "fp-v1", 2, "REVOKED", 0L, now, "cloud-k1", "forged")))
                    .getStatusCode());
            assertEquals(HttpStatus.UNAUTHORIZED, assertThrows(ResponseStatusException.class,
                    () -> enforcer.applyBeneficiaryUpdate(signUpdate(
                            cloudPair, "wrong-kid", "gw-1", "tenant-a", "sup-1", "ba-1", "fp-v1", 2, "REVOKED", 0L, now)))
                    .getStatusCode());
            assertEquals(HttpStatus.FORBIDDEN, assertThrows(ResponseStatusException.class,
                    () -> enforcer.applyBeneficiaryUpdate(signUpdate(
                            cloudPair, "cloud-k1", "gw-1", "tenant-OTHER", "sup-1", "ba-1", "fp-v1", 2, "REVOKED", 0L, now)))
                    .getStatusCode());
            assertEquals(HttpStatus.FORBIDDEN, assertThrows(ResponseStatusException.class,
                    () -> enforcer.applyBeneficiaryUpdate(signUpdate(
                            cloudPair, "cloud-k1", "gw-OTHER", "tenant-a", "sup-1", "ba-1", "fp-v1", 2, "REVOKED", 0L, now)))
                    .getStatusCode());

            // 3. Cooling-off NOT expired -> ACTIVE update acknowledged, payment BLOCKED (409), 0 connector calls.
            GatewayModels.BeneficiaryAckResponse coolAck = enforcer.applyBeneficiaryUpdate(signUpdate(
                    cloudPair, "cloud-k1", "gw-1", "tenant-a", "sup-1", "ba-cool", "fp-cool", 1, "ACTIVE", future, now));
            assertTrue(coolAck.acknowledged());
            assertEquals(future, coolAck.activatesAtEpochSeconds());
            GatewayModels.ExecutePaymentRequest coolReq = signedPaymentRequest(
                    cloudPair, om, "jti-cool-1", "sup-1", "ba-cool", "fp-cool", 1);
            assertEquals(HttpStatus.CONFLICT, assertThrows(ResponseStatusException.class,
                    () -> enforcer.verifyAndExecute(coolReq)).getStatusCode());
            assertEquals(0, connectorCalls.get());

            // 4. Wrong supplierId with valid fingerprint -> BLOCKED (409), 0 connector calls.
            enforcer.applyBeneficiaryUpdate(signUpdate(
                    cloudPair, "cloud-k1", "gw-1", "tenant-a", "sup-1", "ba-ok", "fp-ok", 1, "ACTIVE", past, now));
            GatewayModels.ExecutePaymentRequest wrongSupReq = signedPaymentRequest(
                    cloudPair, om, "jti-wrong-sup", "sup-EVIL", "ba-ok", "fp-ok", 1);
            assertEquals(HttpStatus.CONFLICT, assertThrows(ResponseStatusException.class,
                    () -> enforcer.verifyAndExecute(wrongSupReq)).getStatusCode());
            assertEquals(0, connectorCalls.get());

            // 5. Idempotent exact duplicate ACTIVE update succeeds cleanly.
            GatewayModels.BeneficiaryAckResponse dupAck = enforcer.applyBeneficiaryUpdate(signUpdate(
                    cloudPair, "cloud-k1", "gw-1", "tenant-a", "sup-1", "ba-ok", "fp-ok", 1, "ACTIVE", past, now + 5));
            assertTrue(dupAck.acknowledged());

            // 6. Conflicting fingerprint at same version MUST fail closed (409).
            assertEquals(HttpStatus.CONFLICT, assertThrows(ResponseStatusException.class,
                    () -> enforcer.applyBeneficiaryUpdate(signUpdate(
                            cloudPair, "cloud-k1", "gw-1", "tenant-a", "sup-1", "ba-ok", "fp-hijack", 1, "ACTIVE", past, now + 6)))
                    .getStatusCode());

            // 7. Old beneficiary (v1) rejected after account modification (v2 PENDING) -> 0 connector calls.
            enforcer.applyBeneficiaryUpdate(signUpdate(
                    cloudPair, "cloud-k1", "gw-1", "tenant-a", "sup-1", "ba-2", "fp-v2", 2, "PENDING", 0L, now));
            GatewayModels.ExecutePaymentRequest reqBa2V1 = signedPaymentRequest(
                    cloudPair, om, "jti-ba2-1", "sup-1", "ba-2", "fp-v1", 1);
            assertEquals(HttpStatus.CONFLICT, assertThrows(ResponseStatusException.class,
                    () -> enforcer.verifyAndExecute(reqBa2V1)).getStatusCode());
            assertEquals(0, connectorCalls.get());

            // 8. Older accountVersion (v1) arriving after v2 MUST fail closed (409).
            assertEquals(HttpStatus.CONFLICT, assertThrows(ResponseStatusException.class,
                    () -> enforcer.applyBeneficiaryUpdate(signUpdate(
                            cloudPair, "cloud-k1", "gw-1", "tenant-a", "sup-1", "ba-2", "fp-v1", 1, "ACTIVE", past, now + 10)))
                    .getStatusCode());

            // 9. Apply valid signed REVOKED on ba-1; replayed ACTIVE after REVOKED (even higher version) MUST fail (409).
            GatewayModels.BeneficiaryAckResponse revAck = enforcer.applyBeneficiaryUpdate(validRevoke);
            assertTrue(revAck.acknowledged());
            assertEquals("REVOKED", revAck.status());
            assertEquals(HttpStatus.CONFLICT, assertThrows(ResponseStatusException.class,
                    () -> enforcer.applyBeneficiaryUpdate(signUpdate(
                            cloudPair, "cloud-k1", "gw-1", "tenant-a", "sup-1", "ba-1", "fp-v1", 3, "ACTIVE", past, now + 20)))
                    .getStatusCode());

            // 10. Concurrent verification/revocation/payment race on ba-race: once revoked, no payment succeeds.
            enforcer.applyBeneficiaryUpdate(signUpdate(
                    cloudPair, "cloud-k1", "gw-1", "tenant-a", "sup-1", "ba-race", "fp-race", 1, "ACTIVE", past, now));
            AtomicInteger racePayments = new AtomicInteger();
            FinanceConnector raceConnector = new FinanceConnector() {
                @Override public GatewayModels.ExecutionOutcome execute(
                        String jti, String ref, BigDecimal amt, String ccy, String fp, String in, String sig) {
                    racePayments.incrementAndGet();
                    return new GatewayModels.ExecutionOutcome("SUCCEEDED", ref, "ok");
                }
                @Override public String queryStatus(String ref) { return "UNKNOWN"; }
            };
            DualRootEnforcer raceEnforcer = buildEnforcer(ledger, raceConnector, noopCloud, om, gwPriv, gwPub, cloudPub);
            raceEnforcer.applyRevocation(new GatewayModels.RevocationUpdateRequest("gw-1", "tenant-a", "mnd-1", 1, 1));
            try (ExecutorService pool = Executors.newFixedThreadPool(4)) {
                List<Callable<Void>> tasks = List.of(
                        () -> {
                            try {
                                raceEnforcer.applyBeneficiaryUpdate(signUpdate(
                                        cloudPair, "cloud-k1", "gw-1", "tenant-a", "sup-1", "ba-race", "fp-race", 2, "REVOKED", 0L, now + 1));
                            } catch (Exception ignored) { }
                            return null;
                        },
                        () -> {
                            try {
                                raceEnforcer.verifyAndExecute(signedPaymentRequest(
                                        cloudPair, om, "jti-race-1", "sup-1", "ba-race", "fp-race", 1));
                            } catch (ResponseStatusException ignored) { }
                            return null;
                        },
                        () -> {
                            try {
                                raceEnforcer.verifyAndExecute(signedPaymentRequest(
                                        cloudPair, om, "jti-race-2", "sup-1", "ba-race", "fp-race", 1));
                            } catch (ResponseStatusException ignored) { }
                            return null;
                        });
                for (Future<Void> f : pool.invokeAll(tasks)) {
                    f.get();
                }
            }
            // After race settles, ba-race MUST be REVOKED and subsequent payments MUST fail with 0 extra calls.
            int afterRace = racePayments.get();
            assertEquals("REVOKED", ledger.findBeneficiaryState("tenant-a", "ba-race").orElseThrow().status());
            assertEquals(HttpStatus.CONFLICT, assertThrows(ResponseStatusException.class,
                    () -> raceEnforcer.verifyAndExecute(signedPaymentRequest(
                            cloudPair, om, "jti-race-after", "sup-1", "ba-race", "fp-race", 1))).getStatusCode());
            assertEquals(afterRace, racePayments.get());
        }

        // 11. Restart gateway from durable ledger file -> REVOKED persists and blocks payment with 0 connector calls.
        try (DurableExecutionLedger restartedLedger = new DurableExecutionLedger(ledgerFile.toString(), false)) {
            DualRootEnforcer restarted = buildEnforcer(restartedLedger, countingConnector, noopCloud, om, gwPriv, gwPub, cloudPub);
            restarted.applyRevocation(new GatewayModels.RevocationUpdateRequest("gw-1", "tenant-a", "mnd-1", 1, 1));
            GatewayModels.ExecutePaymentRequest reqRevoked = signedPaymentRequest(
                    cloudPair, om, "jti-rev-1", "sup-1", "ba-1", "fp-v1", 1);
            assertEquals(HttpStatus.CONFLICT, assertThrows(ResponseStatusException.class,
                    () -> restarted.verifyAndExecute(reqRevoked)).getStatusCode());
            assertEquals(0, connectorCalls.get());
        }
    }

    private static DualRootEnforcer buildEnforcer(
            ExecutionLedger ledger, FinanceConnector connector, CloudControlPlaneClient cloud,
            ObjectMapper om, String gwPriv, String gwPub, String cloudPub) {
        return new DualRootEnforcer(
                new GatewaySigner(gwPriv, gwPub, "gw-k1", false),
                ledger, connector, cloud, new InMemoryConfirmationOutbox(),
                new OutboxWorker(new InMemoryConfirmationOutbox(), cloud), om,
                "gw-1", "trustrail-cloud", "tenant-a", "cloud-k1", cloudPub,
                new BigDecimal("5000.00"), new BigDecimal("25000.00"),
                new BigDecimal("25000.00"), new BigDecimal("25000.00"),
                "USD", 300, 30, false);
    }

    private static GatewayModels.BeneficiaryStatusUpdateRequest signUpdate(
            KeyPair cloudPair, String keyId, String gwId, String tenantId, String supplierId,
            String bankAccountId, String fingerprint, int version, String status,
            long activatesAt, long ts) throws Exception {
        String canonical = DualRootEnforcer.canonicalBeneficiaryUpdateInput(
                gwId, tenantId, supplierId, bankAccountId, fingerprint, version, status, activatesAt, ts);
        Signature s = Signature.getInstance("Ed25519");
        s.initSign(cloudPair.getPrivate());
        s.update(canonical.getBytes(StandardCharsets.UTF_8));
        String sig = Base64.getUrlEncoder().withoutPadding().encodeToString(s.sign());
        return new GatewayModels.BeneficiaryStatusUpdateRequest(
                gwId, tenantId, supplierId, bankAccountId, fingerprint, version, status, activatesAt, ts, keyId, sig);
    }

    private static GatewayModels.ExecutePaymentRequest signedPaymentRequest(
            KeyPair cloudPair, ObjectMapper om, String jti, String supplierId,
            String bankAccountId, String fingerprint, int accountVersion) throws Exception {
        Map<String, Object> action = new LinkedHashMap<>();
        action.put("supplierId", supplierId);
        action.put("bankAccountId", bankAccountId);
        action.put("beneficiaryFingerprint", fingerprint);
        action.put("beneficiaryAccountVersion", accountVersion);
        action.put("amount", "100.00");
        action.put("currency", "USD");
        action.put("invoiceReference", "INV-1");
        action.put("normalizedInvoiceReference", "INV1");

        Map<String, Object> envelope = new LinkedHashMap<>();
        envelope.put("schemaVersion", "1");
        envelope.put("tenantId", "tenant-a");
        envelope.put("entityId", "default");
        envelope.put("agentId", "agent-1");
        envelope.put("mandateId", "mnd-1");
        envelope.put("integrationId", "gw-1");
        envelope.put("policyVersion", 1);
        envelope.put("action", action);

        String txHash = CanonicalJson.hashPaymentEnvelope(om, envelope);
        long now = Instant.now().getEpochSecond();
        Map<String, Object> header = Map.of("alg", "EdDSA", "typ", "JWT", "kid", "cloud-k1");
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", "trustrail-cloud");
        claims.put("aud", "gw-1");
        claims.put("tenant_id", "tenant-a");
        claims.put("decision_id", jti);
        claims.put("agent_id", "agent-1");
        claims.put("mandate_id", "mnd-1");
        claims.put("transaction_hash", txHash);
        claims.put("jti", jti);
        claims.put("policy_version", 1);
        claims.put("tenant_epoch", 1);
        claims.put("mandate_epoch", 1);
        claims.put("iat", now - 1);
        claims.put("exp", now + 60);

        String h = Base64.getUrlEncoder().withoutPadding().encodeToString(om.writeValueAsBytes(header));
        String c = Base64.getUrlEncoder().withoutPadding().encodeToString(om.writeValueAsBytes(claims));
        String signingInput = h + "." + c;
        Signature s = Signature.getInstance("Ed25519");
        s.initSign(cloudPair.getPrivate());
        s.update(signingInput.getBytes(StandardCharsets.US_ASCII));
        String sig = Base64.getUrlEncoder().withoutPadding().encodeToString(s.sign());
        return new GatewayModels.ExecutePaymentRequest(signingInput + "." + sig, txHash, envelope);
    }
}
