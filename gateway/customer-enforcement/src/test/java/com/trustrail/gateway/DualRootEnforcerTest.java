package com.trustrail.gateway;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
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
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

class DualRootEnforcerTest {

    @TempDir
    Path tempDir;

    private KeyPair cloudKey;
    private GatewaySigner localSigner;
    private DurableExecutionLedger ledger;
    private MockFinanceConnector connector;
    private DualRootEnforcer enforcer;
    private ObjectMapper objectMapper;

    @BeforeEach
    void setUp() throws Exception {
        objectMapper = new ObjectMapper();
        cloudKey = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        localSigner = new GatewaySigner("", "", "ignored");
        ledger = new DurableExecutionLedger(tempDir.resolve("ledger.json").toString());
        connector = new MockFinanceConnector();
        String cloudPubBase64 = Base64.getEncoder().encodeToString(cloudKey.getPublic().getEncoded());
        enforcer = new DualRootEnforcer(
                localSigner, ledger, connector, objectMapper,
                "gateway-001", cloudPubBase64,
                new BigDecimal("5000.00"), new BigDecimal("10000.00"), "USD", 300);
    }

    @Test
    void executesValidCloudTokenAndProducesCustomerCoSignature() throws Exception {
        String jti = UUID.randomUUID().toString();
        String txHash = "sha256:001122";
        String token = signCloudToken(cloudKey, "gateway-001", "tenant-1", "mnd-1",
                jti, txHash, 1, 1, 120);

        GatewayModels.LedgerEntry entry = enforcer.verifyAndExecute(
                new GatewayModels.ExecutePaymentRequest(
                        token, txHash, new BigDecimal("1200.00"), "USD", "fp-1", "SUCCEEDED"));

        assertEquals("SUCCEEDED", entry.status());
        assertNotNull(entry.localCoSignature());
        assertEquals(localSigner.keyId(), entry.localKeyId());
        assertTrue(entry.executionReference().startsWith("MOCK-BANK-"));
    }

    @Test
    void compromisedCloudSigningKeyCannotExceedLocalSingleOrDailyCeiling() throws Exception {
        // Attacker steals cloud private key and mints valid $50,000 receipt -> blocked by $5,000 ceiling.
        String bigToken = signCloudToken(cloudKey, "gateway-001", "tenant-1", "mnd-1",
                UUID.randomUUID().toString(), "sha256:big", 1, 1, 120);
        ResponseStatusException singleCap = assertThrows(ResponseStatusException.class, () ->
                enforcer.verifyAndExecute(new GatewayModels.ExecutePaymentRequest(
                        bigToken, "sha256:big", new BigDecimal("50000.00"), "USD", "fp-1", "SUCCEEDED")));
        assertEquals(HttpStatus.FORBIDDEN, singleCap.getStatusCode());

        // Attacker mints three $4,000 receipts against $10,000 daily ceiling -> 3rd is blocked!
        for (int i = 0; i < 2; i++) {
            String t = signCloudToken(cloudKey, "gateway-001", "tenant-1", "mnd-1",
                    UUID.randomUUID().toString(), "sha256:ok-" + i, 1, 1, 120);
            assertEquals("SUCCEEDED", enforcer.verifyAndExecute(new GatewayModels.ExecutePaymentRequest(
                    t, "sha256:ok-" + i, new BigDecimal("4000.00"), "USD", "fp-1", "SUCCEEDED")).status());
        }
        String third = signCloudToken(cloudKey, "gateway-001", "tenant-1", "mnd-1",
                UUID.randomUUID().toString(), "sha256:third", 1, 1, 120);
        ResponseStatusException dailyCap = assertThrows(ResponseStatusException.class, () ->
                enforcer.verifyAndExecute(new GatewayModels.ExecutePaymentRequest(
                        third, "sha256:third", new BigDecimal("4000.00"), "USD", "fp-1", "SUCCEEDED")));
        assertEquals(HttpStatus.FORBIDDEN, dailyCap.getStatusCode());
    }

    @Test
    void rejectsStaleRevocationEpochsAndUnsignedDirectBypass() throws Exception {
        // Unsigned direct bypass attempt fails closed (401).
        ResponseStatusException missing = assertThrows(ResponseStatusException.class, () ->
                enforcer.verifyAndExecute(new GatewayModels.ExecutePaymentRequest(
                        null, "sha256:x", new BigDecimal("100.00"), "USD", "fp-1", "SUCCEEDED")));
        assertEquals(HttpStatus.UNAUTHORIZED, missing.getStatusCode());

        // Local revocation advances mandate_epoch -> 2.
        enforcer.applyRevocation(new GatewayModels.RevocationUpdateRequest("tenant-1", "mnd-1", 1, 2));
        String staleToken = signCloudToken(cloudKey, "gateway-001", "tenant-1", "mnd-1",
                UUID.randomUUID().toString(), "sha256:stale", 1, 1, 120);
        ResponseStatusException staleErr = assertThrows(ResponseStatusException.class, () ->
                enforcer.verifyAndExecute(new GatewayModels.ExecutePaymentRequest(
                        staleToken, "sha256:stale", new BigDecimal("100.00"), "USD", "fp-1", "SUCCEEDED")));
        assertEquals(HttpStatus.CONFLICT, staleErr.getStatusCode());
    }

    @Test
    void preventsConcurrentReplayOfSameJtiAcrossTenThreads() throws Exception {
        String jti = UUID.randomUUID().toString();
        String txHash = "sha256:race";
        String token = signCloudToken(cloudKey, "gateway-001", "tenant-1", "mnd-1",
                jti, txHash, 1, 1, 120);
        GatewayModels.ExecutePaymentRequest req = new GatewayModels.ExecutePaymentRequest(
                token, txHash, new BigDecimal("500.00"), "USD", "fp-1", "SUCCEEDED");

        AtomicInteger successes = new AtomicInteger();
        AtomicInteger conflicts = new AtomicInteger();
        try (ExecutorService pool = Executors.newFixedThreadPool(10)) {
            List<Future<Void>> futures = pool.invokeAll(java.util.stream.IntStream.range(0, 10)
                    .mapToObj(i -> (Callable<Void>) () -> {
                        try {
                            enforcer.verifyAndExecute(req);
                            successes.incrementAndGet();
                        } catch (ResponseStatusException e) {
                            if (e.getStatusCode() == HttpStatus.CONFLICT) {
                                conflicts.incrementAndGet();
                            }
                        }
                        return null;
                    })
                    .toList());
            for (Future<Void> f : futures) {
                f.get();
            }
        }
        assertEquals(1, successes.get());
        assertEquals(9, conflicts.get());
    }

    @Test
    void handlesTimeoutAsUnknownBlocksReplayAndReconcilesToSucceeded() throws Exception {
        String jti = UUID.randomUUID().toString();
        String txHash = "sha256:timeout";
        String token = signCloudToken(cloudKey, "gateway-001", "tenant-1", "mnd-1",
                jti, txHash, 1, 1, 120);
        GatewayModels.ExecutePaymentRequest req = new GatewayModels.ExecutePaymentRequest(
                token, txHash, new BigDecimal("500.00"), "USD", "fp-1", "TIMEOUT");

        GatewayModels.LedgerEntry initial = enforcer.verifyAndExecute(req);
        assertEquals("UNKNOWN", initial.status());

        // Replaying the same receipt after timeout must be rejected (409).
        ResponseStatusException replay = assertThrows(ResponseStatusException.class, () ->
                enforcer.verifyAndExecute(req));
        assertEquals(HttpStatus.CONFLICT, replay.getStatusCode());

        // Independent reconciliation resolves UNKNOWN -> SUCCEEDED using the bank reference.
        GatewayModels.LedgerEntry reconciled = enforcer.reconcile(jti);
        assertEquals("SUCCEEDED", reconciled.status());
        assertEquals(initial.executionReference(), reconciled.executionReference());
    }

    @Test
    void rejectsCurrencyMismatchAgainstLocalCeiling() throws Exception {
        String token = signCloudToken(cloudKey, "gateway-001", "tenant-1", "mnd-1",
                UUID.randomUUID().toString(), "sha256:eur", 1, 1, 120);
        ResponseStatusException err = assertThrows(ResponseStatusException.class, () ->
                enforcer.verifyAndExecute(new GatewayModels.ExecutePaymentRequest(
                        token, "sha256:eur", new BigDecimal("100.00"), "EUR", "fp-1", "SUCCEEDED")));
        assertEquals(HttpStatus.FORBIDDEN, err.getStatusCode());
    }

    private String signCloudToken(
            KeyPair pair, String aud, String tenantId, String mandateId,
            String jti, String txHash, long tenantEpoch, long mandateEpoch, long ttlSeconds) throws Exception {
        long now = Instant.now().getEpochSecond();
        String header = Base64.getUrlEncoder().withoutPadding().encodeToString(
                objectMapper.writeValueAsBytes(Map.of("alg", "EdDSA", "typ", "JWT", "kid", "cloud-k1")));
        String payload = Base64.getUrlEncoder().withoutPadding().encodeToString(
                objectMapper.writeValueAsBytes(Map.of(
                        "iss", "trustrail-test",
                        "aud", aud,
                        "tenant_id", tenantId,
                        "mandate_id", mandateId,
                        "transaction_hash", txHash,
                        "jti", jti,
                        "tenant_epoch", tenantEpoch,
                        "mandate_epoch", mandateEpoch,
                        "iat", now,
                        "exp", now + ttlSeconds)));
        String input = header + "." + payload;
        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(pair.getPrivate());
        signer.update(input.getBytes(StandardCharsets.US_ASCII));
        String sig = Base64.getUrlEncoder().withoutPadding().encodeToString(signer.sign());
        return input + "." + sig;
    }
}
