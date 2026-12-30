package com.trustrail.gateway;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.exc.UnrecognizedPropertyException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

class DualRootEnforcerTest {

    private static final String GATEWAY_ID = "gateway-001";
    private static final String EXPECTED_ISSUER = "trustrail-test";
    private static final String EXPECTED_TENANT = "tenant-pinned-1";
    private static final String EXPECTED_KEY_ID = "cloud-k1";
    private static final String AGENT_ID = "agent-101";

    @TempDir
    Path tempDir;

    private KeyPair cloudKey;
    private GatewaySigner localSigner;
    private InMemoryConfirmationOutbox outbox;
    private OutboxWorker outboxWorker;
    private DurableExecutionLedger ledger;
    private MockFinanceConnector connector;
    private RecordingCloudClient cloudClient;
    private DualRootEnforcer enforcer;
    private ObjectMapper objectMapper;

    @BeforeEach
    void setUp() throws Exception {
        objectMapper = new ObjectMapper();
        cloudKey = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        localSigner = new GatewaySigner("", "", "ignored", true);
        outbox = new InMemoryConfirmationOutbox();
        cloudClient = new RecordingCloudClient();
        outboxWorker = new OutboxWorker(outbox, cloudClient);
        ledger = new DurableExecutionLedger(tempDir.resolve("ledger.json").toString(), true, outbox);
        connector = new MockFinanceConnector(localSigner);
        String cloudPubBase64 = Base64.getEncoder().encodeToString(cloudKey.getPublic().getEncoded());
        enforcer = new DualRootEnforcer(
                localSigner, ledger, connector, cloudClient, outbox, outboxWorker, objectMapper,
                GATEWAY_ID, EXPECTED_ISSUER, EXPECTED_TENANT, EXPECTED_KEY_ID, cloudPubBase64,
                new BigDecimal("5000.00"),
                new BigDecimal("10000.00"), new BigDecimal("10000.00"), new BigDecimal("10000.00"),
                "USD", 300, 30, true);
        enforcer.applyRevocation(new GatewayModels.RevocationUpdateRequest(GATEWAY_ID, EXPECTED_TENANT, "", 1, 0));
        long past = Instant.now().getEpochSecond() - 60;
        for (String fp : List.of("fp-verified-1", "fp-good", "fp-1")) {
            ledger.recordBeneficiaryState(EXPECTED_TENANT,
                    new GatewayModels.BeneficiaryState("sup-501", "acct-" + fp, fp, 1, "ACTIVE", past, past));
        }
    }

    @AfterEach
    void tearDown() throws Exception {
        if (ledger != null) {
            ledger.close();
        }
    }

    @Test
    void executesValidEnvelopeAndProducesCustomerCoSignature() throws Exception {
        String jti = UUID.randomUUID().toString();
        Map<String, Object> env = sampleEnvelope(EXPECTED_TENANT, AGENT_ID, "mnd-1", 1, "1200.00", "USD", "fp-verified-1", "INV-1");
        String txHash = CanonicalJson.hashPaymentEnvelope(objectMapper, env);
        String token = signCloudToken(cloudKey, EXPECTED_KEY_ID, EXPECTED_ISSUER, GATEWAY_ID,
                EXPECTED_TENANT, AGENT_ID, "mnd-1", jti, jti, 1, txHash, 1, 1, 120);

        GatewayModels.LedgerEntry entry = enforcer.verifyAndExecute(
                new GatewayModels.ExecutePaymentRequest(token, txHash, env));

        assertEquals("SUCCEEDED", entry.status());
        assertEquals("TR-" + jti, entry.executionReference());
        assertNotNull(entry.localCoSignature());
        assertEquals(localSigner.keyId(), entry.localKeyId());
        assertEquals(1, connector.invocationCount());
        assertEquals(1, cloudClient.consumes.get());
        assertEquals(1, cloudClient.confirms.get());
        assertEquals(0, enforcer.pendingConfirmCount());
    }

    @Test
    void p1BlocksTamperedAmountOrBeneficiaryWithZeroConnectorCalls() throws Exception {
        String jti = UUID.randomUUID().toString();
        Map<String, Object> approved = sampleEnvelope(EXPECTED_TENANT, AGENT_ID, "mnd-1", 1, "10.00", "USD", "fp-good", "INV-10");
        String approvedHash = CanonicalJson.hashPaymentEnvelope(objectMapper, approved);
        String token = signCloudToken(cloudKey, EXPECTED_KEY_ID, EXPECTED_ISSUER, GATEWAY_ID,
                EXPECTED_TENANT, AGENT_ID, "mnd-1", jti, jti, 1, approvedHash, 1, 1, 120);

        Map<String, Object> tampered = sampleEnvelope(EXPECTED_TENANT, AGENT_ID, "mnd-1", 1, "5000.00", "USD", "fp-attacker", "INV-10");
        ResponseStatusException err = assertThrows(ResponseStatusException.class, () ->
                enforcer.verifyAndExecute(new GatewayModels.ExecutePaymentRequest(token, approvedHash, tampered)));

        assertEquals(HttpStatus.CONFLICT, err.getStatusCode());
        assertEquals(0, connector.invocationCount());
    }

    @Test
    void f03OutboxRetryAndF09CoSignatureAndF10RevocationStaleness() throws Exception {
        cloudClient.rejectConsume = true;
        String rejJti = UUID.randomUUID().toString();
        Map<String, Object> rejEnv = sampleEnvelope(EXPECTED_TENANT, AGENT_ID, "mnd-1", 1, "200.00", "USD", "fp-1", "INV-CLOUD-REJ");
        String rejHash = CanonicalJson.hashPaymentEnvelope(objectMapper, rejEnv);
        String rejToken = signCloudToken(cloudKey, EXPECTED_KEY_ID, EXPECTED_ISSUER, GATEWAY_ID,
                EXPECTED_TENANT, AGENT_ID, "mnd-1", rejJti, rejJti, 1, rejHash, 1, 1, 120);
        ResponseStatusException consumeErr = assertThrows(ResponseStatusException.class, () ->
                enforcer.verifyAndExecute(new GatewayModels.ExecutePaymentRequest(rejToken, rejHash, rejEnv)));
        assertEquals(HttpStatus.CONFLICT, consumeErr.getStatusCode());
        assertEquals(0, connector.invocationCount());
        cloudClient.rejectConsume = false;

        cloudClient.failConfirm = true;
        String retryJti = UUID.randomUUID().toString();
        Map<String, Object> retryEnv = sampleEnvelope(EXPECTED_TENANT, AGENT_ID, "mnd-1", 1, "200.00", "USD", "fp-1", "INV-CNF-RETRY");
        String retryHash = CanonicalJson.hashPaymentEnvelope(objectMapper, retryEnv);
        String retryToken = signCloudToken(cloudKey, EXPECTED_KEY_ID, EXPECTED_ISSUER, GATEWAY_ID,
                EXPECTED_TENANT, AGENT_ID, "mnd-1", retryJti, retryJti, 1, retryHash, 1, 1, 120);
        assertEquals("SUCCEEDED", enforcer.verifyAndExecute(
                new GatewayModels.ExecutePaymentRequest(retryToken, retryHash, retryEnv)).status());
        assertEquals(1, enforcer.pendingConfirmCount());
        cloudClient.failConfirm = false;
        assertEquals(1, outboxWorker.runOnce(10, Instant.now().plusSeconds(10), 30));
        assertEquals(0, enforcer.pendingConfirmCount());

        assertThrows(IllegalStateException.class, () -> new GatewaySigner("", "", "gw-prod", false));
        assertThrows(SecurityException.class, () -> connector.execute(
                "jti-bypass", "TR-bypass", new BigDecimal("10.00"), "USD", "fp-1", "fake-input", "bad-sig"));

        String cloudPubBase64 = Base64.getEncoder().encodeToString(cloudKey.getPublic().getEncoded());
        MockFinanceConnector freshConnector = new MockFinanceConnector(localSigner);
        DualRootEnforcer staleGateway = new DualRootEnforcer(
                localSigner, ledger, freshConnector, cloudClient, outbox, outboxWorker, objectMapper,
                GATEWAY_ID, EXPECTED_ISSUER, EXPECTED_TENANT, EXPECTED_KEY_ID, cloudPubBase64,
                new BigDecimal("5000.00"),
                new BigDecimal("10000.00"), new BigDecimal("10000.00"), new BigDecimal("10000.00"),
                "USD", 300, 30, true);
        String staleJti = UUID.randomUUID().toString();
        Map<String, Object> staleEnv = sampleEnvelope(EXPECTED_TENANT, AGENT_ID, "mnd-1", 1, "100.00", "USD", "fp-1", "INV-STALE-HB");
        String staleHash = CanonicalJson.hashPaymentEnvelope(objectMapper, staleEnv);
        String staleToken = signCloudToken(cloudKey, EXPECTED_KEY_ID, EXPECTED_ISSUER, GATEWAY_ID,
                EXPECTED_TENANT, AGENT_ID, "mnd-1", staleJti, staleJti, 1, staleHash, 1, 1, 120);
        ResponseStatusException hbErr = assertThrows(ResponseStatusException.class, () ->
                staleGateway.verifyAndExecute(new GatewayModels.ExecutePaymentRequest(staleToken, staleHash, staleEnv)));
        assertEquals(HttpStatus.SERVICE_UNAVAILABLE, hbErr.getStatusCode());
        assertEquals(0, freshConnector.invocationCount());
    }

    @Test
    void rejectsUnauthorizedCrossTenantWrongGatewayAndBackwardsRevocationUpdates() {
        // Dedicated revocation token required on GatewayController.
        GatewayController controller = new GatewayController(enforcer, ledger, outbox, "exec-secret", "rev-secret");
        ResponseStatusException reusedExecToken = assertThrows(ResponseStatusException.class, () ->
                controller.applyRevocation("exec-secret",
                        new GatewayModels.RevocationUpdateRequest(GATEWAY_ID, EXPECTED_TENANT, "mnd-1", 2, 2)));
        assertEquals(HttpStatus.UNAUTHORIZED, reusedExecToken.getStatusCode());

        // Missing/blank gatewayId is now REQUIRED and rejected (422).
        ResponseStatusException missingGw = assertThrows(ResponseStatusException.class, () ->
                controller.applyRevocation("rev-secret",
                        new GatewayModels.RevocationUpdateRequest(null, EXPECTED_TENANT, "mnd-1", 2, 2)));
        assertEquals(HttpStatus.UNPROCESSABLE_ENTITY, missingGw.getStatusCode());
        ResponseStatusException blankGw = assertThrows(ResponseStatusException.class, () ->
                controller.applyRevocation("rev-secret",
                        new GatewayModels.RevocationUpdateRequest("   ", EXPECTED_TENANT, "mnd-1", 2, 2)));
        assertEquals(HttpStatus.UNPROCESSABLE_ENTITY, blankGw.getStatusCode());

        // Cross-tenant revocation rejected (403).
        ResponseStatusException crossTenant = assertThrows(ResponseStatusException.class, () ->
                controller.applyRevocation("rev-secret",
                        new GatewayModels.RevocationUpdateRequest(GATEWAY_ID, "evil-tenant", "mnd-1", 2, 2)));
        assertEquals(HttpStatus.FORBIDDEN, crossTenant.getStatusCode());

        // Wrong gatewayId rejected (403).
        ResponseStatusException wrongGw = assertThrows(ResponseStatusException.class, () ->
                controller.applyRevocation("rev-secret",
                        new GatewayModels.RevocationUpdateRequest("other-gateway", EXPECTED_TENANT, "mnd-1", 2, 2)));
        assertEquals(HttpStatus.FORBIDDEN, wrongGw.getStatusCode());

        // Valid revocation advances tenant floor to 5, then rollback to 3 is rejected (409).
        controller.applyRevocation("rev-secret",
                new GatewayModels.RevocationUpdateRequest(GATEWAY_ID, EXPECTED_TENANT, "mnd-1", 5, 4));
        ResponseStatusException rollback = assertThrows(ResponseStatusException.class, () ->
                controller.applyRevocation("rev-secret",
                        new GatewayModels.RevocationUpdateRequest(GATEWAY_ID, EXPECTED_TENANT, "mnd-1", 3, 2)));
        assertEquals(HttpStatus.CONFLICT, rollback.getStatusCode());
        assertEquals(5L, ledger.tenantEpochFloor(EXPECTED_TENANT));
    }

    @Test
    void productionConfigValidatorEnforcesHttpsMtlsPostgresKeysAndTokenSeparation() {
        GatewayProductionConfigValidator invalid = new GatewayProductionConfigValidator(
                true, "file", true, true, false,
                "http://insecure-cloud", "", "", "", "same-token", "same-token", 0, "none", false,
                false, false, "", "", "", "", null,
                "mock", null, "env", true, null);
        List<String> violations = invalid.collectViolations();
        assertTrue(violations.size() >= 12);
        assertThrows(IllegalStateException.class, invalid::validate);

        // Production config with scheduler disabled, outbound mTLS disabled, mock connector, or missing signer must fail closed.
        GatewayProductionConfigValidator missingControls = new GatewayProductionConfigValidator(
                true, "postgres", false, false, true,
                "https://cloud.trustrail.example", "pubkey-base64", "trustrail-prod", "tenant-prod",
                "exec-secret-1", "rev-secret-2", 30, "need", true,
                false, false, "", "", "", "", null,
                "mock", connector, "env", true, localSigner);
        List<String> missingViolations = missingControls.collectViolations();
        assertTrue(missingViolations.stream().anyMatch(m -> m.contains("scheduler-enabled")));
        assertTrue(missingViolations.stream().anyMatch(m -> m.contains("mtls.enabled")));
        assertTrue(missingViolations.stream().anyMatch(m -> m.contains("MockFinanceConnector")));
        assertTrue(missingViolations.stream().anyMatch(m -> m.contains("ephemeral")));
        assertTrue(missingViolations.stream().anyMatch(m -> m.contains("hardware-backed")));
        assertThrows(IllegalStateException.class, missingControls::validate);

        // Non-production skips enforcement cleanly.
        GatewayProductionConfigValidator dev = new GatewayProductionConfigValidator(
                false, "file", true, true, false,
                "", "", "", "", "", "", 0, "none", false,
                false, false, "", "", "", "", null,
                "mock", connector, "env", false, localSigner);
        dev.validate();
    }

    @Test
    void f08RejectsUnknownSimulationModeAndFailedCallHoldsCeiling() throws Exception {
        ObjectMapper strictMapper = new ObjectMapper().enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES);
        assertThrows(UnrecognizedPropertyException.class, () -> strictMapper.readValue(
                "{\"authorizationToken\":\"t\",\"transactionHash\":\"h\",\"paymentEnvelope\":{},\"simulationMode\":\"FAILED\"}",
                GatewayModels.ExecutePaymentRequest.class));

        connector.setModeForTest(MockFinanceConnector.Mode.FAILED);
        for (int i = 0; i < 2; i++) {
            Map<String, Object> env = sampleEnvelope(EXPECTED_TENANT, AGENT_ID, "mnd-1", 1, "5000.00", "USD", "fp-1", "INV-F-" + i);
            String hash = CanonicalJson.hashPaymentEnvelope(objectMapper, env);
            String jti = UUID.randomUUID().toString();
            String token = signCloudToken(cloudKey, EXPECTED_KEY_ID, EXPECTED_ISSUER, GATEWAY_ID,
                    EXPECTED_TENANT, AGENT_ID, "mnd-1", jti, jti, 1, hash, 1, 1, 120);
            assertEquals("FAILED", enforcer.verifyAndExecute(
                    new GatewayModels.ExecutePaymentRequest(token, hash, env)).status());
        }
        Map<String, Object> thirdEnv = sampleEnvelope(EXPECTED_TENANT, AGENT_ID, "mnd-1", 1, "100.00", "USD", "fp-1", "INV-F-3");
        String thirdHash = CanonicalJson.hashPaymentEnvelope(objectMapper, thirdEnv);
        String thirdJti = UUID.randomUUID().toString();
        String thirdToken = signCloudToken(cloudKey, EXPECTED_KEY_ID, EXPECTED_ISSUER, GATEWAY_ID,
                EXPECTED_TENANT, AGENT_ID, "mnd-1", thirdJti, thirdJti, 1, thirdHash, 1, 1, 120);
        ResponseStatusException capErr = assertThrows(ResponseStatusException.class, () ->
                enforcer.verifyAndExecute(new GatewayModels.ExecutePaymentRequest(thirdToken, thirdHash, thirdEnv)));
        assertEquals(HttpStatus.FORBIDDEN, capErr.getStatusCode());
        assertEquals(2, connector.invocationCount());
    }

    @Test
    void f06ConnectorExceptionMarksUnknownAndReconcilesToSucceeded() throws Exception {
        connector.setModeForTest(MockFinanceConnector.Mode.THROW_AFTER_ACCEPT);
        String jti = UUID.randomUUID().toString();
        Map<String, Object> env = sampleEnvelope(EXPECTED_TENANT, AGENT_ID, "mnd-1", 1, "500.00", "USD", "fp-1", "INV-DROP");
        String hash = CanonicalJson.hashPaymentEnvelope(objectMapper, env);
        String token = signCloudToken(cloudKey, EXPECTED_KEY_ID, EXPECTED_ISSUER, GATEWAY_ID,
                EXPECTED_TENANT, AGENT_ID, "mnd-1", jti, jti, 1, hash, 1, 1, 120);
        GatewayModels.ExecutePaymentRequest req = new GatewayModels.ExecutePaymentRequest(token, hash, env);

        ResponseStatusException gwErr = assertThrows(ResponseStatusException.class, () -> enforcer.verifyAndExecute(req));
        assertEquals(HttpStatus.BAD_GATEWAY, gwErr.getStatusCode());
        assertEquals("UNKNOWN", ledger.find(jti).orElseThrow().status());

        ResponseStatusException replay = assertThrows(ResponseStatusException.class, () -> enforcer.verifyAndExecute(req));
        assertEquals(HttpStatus.CONFLICT, replay.getStatusCode());
        assertEquals(1, connector.invocationCount());

        GatewayModels.LedgerEntry reconciled = enforcer.reconcile(jti);
        assertEquals("SUCCEEDED", reconciled.status());
        assertEquals("TR-" + jti, reconciled.executionReference());
        assertFalse(enforcer.pendingConfirmCount() > 0);
    }

    @Test
    void f07MissingFileLedgerFailsClosedAndExclusiveLockBlocksSecondInstance() {
        Path missing = tempDir.resolve("never-created.json");
        assertThrows(IllegalStateException.class, () -> new DurableExecutionLedger(missing.toString(), false, outbox));
        assertThrows(IllegalStateException.class,
                () -> new DurableExecutionLedger(tempDir.resolve("ledger.json").toString(), false, outbox));
    }

    @Test
    void preventsConcurrentJtiReplayAcrossTenThreads() throws Exception {
        Map<String, Object> raceEnv = sampleEnvelope(EXPECTED_TENANT, AGENT_ID, "mnd-2", 1, "500.00", "USD", "fp-1", "INV-RACE");
        String raceHash = CanonicalJson.hashPaymentEnvelope(objectMapper, raceEnv);
        String raceJti = UUID.randomUUID().toString();
        String raceToken = signCloudToken(cloudKey, EXPECTED_KEY_ID, EXPECTED_ISSUER, GATEWAY_ID,
                EXPECTED_TENANT, AGENT_ID, "mnd-2", raceJti, raceJti, 1, raceHash, 1, 1, 120);
        GatewayModels.ExecutePaymentRequest req = new GatewayModels.ExecutePaymentRequest(raceToken, raceHash, raceEnv);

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
        assertEquals(1, connector.invocationCount());
    }

    private static final class RecordingCloudClient implements CloudControlPlaneClient {
        final AtomicInteger consumes = new AtomicInteger();
        final AtomicInteger confirms = new AtomicInteger();
        volatile boolean rejectConsume = false;
        volatile boolean failConfirm = false;

        @Override public boolean isEnabled() { return true; }

        @Override
        public void consume(String authorizationToken, String transactionHash, String gatewayId, String idempotencyKey) {
            if (rejectConsume) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "Cloud rejected consume");
            }
            consumes.incrementAndGet();
        }

        @Override
        public void confirm(String decisionId, String executionReference, String executionStatus, String idempotencyKey) {
            if (failConfirm) {
                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Cloud confirm unavailable");
            }
            confirms.incrementAndGet();
        }
    }

    private static Map<String, Object> sampleEnvelope(
            String tenantId, String agentId, String mandateId, int policyVersion,
            String amount, String currency, String fingerprint, String invoiceRef) {
        Map<String, Object> action = new LinkedHashMap<>();
        action.put("type", "INVOICE_PAYMENT");
        action.put("supplierId", "sup-501");
        action.put("bankAccountId", "acct-" + fingerprint);
        action.put("beneficiaryFingerprint", fingerprint);
        action.put("beneficiaryAccountVersion", 1);
        action.put("invoiceReference", invoiceRef);
        action.put("normalizedInvoiceReference", invoiceRef.toLowerCase(java.util.Locale.ROOT));
        action.put("amount", amount);
        action.put("currency", currency);
        action.put("rail", "BANK_TRANSFER");
        action.put("feeBearer", "SHA");

        Map<String, Object> envelope = new LinkedHashMap<>();
        envelope.put("schemaVersion", "1");
        envelope.put("tenantId", tenantId);
        envelope.put("entityId", "entity-us");
        envelope.put("agentId", agentId);
        envelope.put("mandateId", mandateId);
        envelope.put("mandateVersion", 1);
        envelope.put("policyVersion", policyVersion);
        envelope.put("integrationId", GATEWAY_ID);
        envelope.put("action", action);
        envelope.put("context", Map.of());
        return envelope;
    }

    private String signCloudToken(
            KeyPair pair, String kid, String iss, String aud, String tenantId,
            String agentId, String mandateId, String jti, String decisionId,
            int policyVersion, String txHash, long tenantEpoch, long mandateEpoch, long ttlSeconds) throws Exception {
        long now = Instant.now().getEpochSecond();
        String header = Base64.getUrlEncoder().withoutPadding().encodeToString(
                objectMapper.writeValueAsBytes(Map.of("alg", "EdDSA", "typ", "JWT", "kid", kid)));
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", iss);
        claims.put("aud", aud);
        claims.put("tenant_id", tenantId);
        claims.put("agent_id", agentId);
        claims.put("mandate_id", mandateId);
        claims.put("decision_id", decisionId == null ? jti : decisionId);
        claims.put("policy_version", policyVersion);
        claims.put("transaction_hash", txHash);
        claims.put("jti", jti);
        claims.put("tenant_epoch", tenantEpoch);
        claims.put("mandate_epoch", mandateEpoch);
        claims.put("iat", now);
        claims.put("exp", now + ttlSeconds);
        String payload = Base64.getUrlEncoder().withoutPadding().encodeToString(
                objectMapper.writeValueAsBytes(claims));
        String input = header + "." + payload;
        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(pair.getPrivate());
        signer.update(input.getBytes(StandardCharsets.US_ASCII));
        String sig = Base64.getUrlEncoder().withoutPadding().encodeToString(signer.sign());
        return input + "." + sig;
    }
}
