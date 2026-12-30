package com.trustrail.gateway;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.math.BigDecimal;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

class RuntimeHardeningPr17Test {

    private static final String GW_ID = "gw-pr17";
    private static final String ISSUER = "trustrail-pr17";
    private static final String TENANT = "tenant-pr17";

    @TempDir
    Path tempDir;

    @Test
    void f19ApplicationFileYmlHasNoNulBytesAndExcludesDataSourceAndFlyway() throws Exception {
        try (InputStream in = getClass().getClassLoader().getResourceAsStream("application-file.yml")) {
            byte[] bytes = in.readAllBytes();
            assertTrue(bytes.length > 0);
            for (byte b : bytes) {
                assertFalse(b == 0, "application-file.yml must not contain NUL bytes");
            }
            String yaml = new String(bytes, StandardCharsets.UTF_8);
            assertTrue(yaml.contains("DataSourceAutoConfiguration"));
            assertTrue(yaml.contains("DataSourceTransactionManagerAutoConfiguration"));
            assertTrue(yaml.contains("JdbcTemplateAutoConfiguration"));
            assertTrue(yaml.contains("FlywayAutoConfiguration"));
            assertTrue(yaml.contains("ledger-mode: file"));
        }
    }

    @Test
    void n02OAuth2ClientCredentialsCachesRefreshesAndRetriesOnceOn401() throws Exception {
        AtomicInteger tokenHits = new AtomicInteger();
        AtomicInteger consumeHits = new AtomicInteger();
        AtomicReference<String> lastAuth = new AtomicReference<>();
        AtomicReference<String> lastTokenForm = new AtomicReference<>();

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/oauth/token", ex -> {
            int n = tokenHits.incrementAndGet();
            lastTokenForm.set(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            String resp = "{\"access_token\":\"tok-" + n + "\",\"expires_in\":3600,\"token_type\":\"Bearer\"}";
            byte[] bytes = resp.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(200, bytes.length);
            ex.getResponseBody().write(bytes);
            ex.close();
        });
        server.createContext("/api/v1/executions/consume", ex -> {
            int hit = consumeHits.incrementAndGet();
            String auth = ex.getRequestHeaders().getFirst("Authorization");
            lastAuth.set(auth);
            int code = (hit == 2) ? 401 : 200; // Simulate rotated/expired token on 2nd call
            ex.sendResponseHeaders(code, -1);
            ex.close();
        });
        server.start();
        try {
            String base = "http://127.0.0.1:" + server.getAddress().getPort();
            HttpCloudControlPlaneClient client = new HttpCloudControlPlaneClient(
                    new ObjectMapper(), null, base, TENANT, "",
                    base + "/oauth/token", "gw-client-1", "gw-secret-1", "trustrail.consume", false);
            assertTrue(client.isEnabled());

            // 1st call fetches tok-1.
            client.consume("jwt-1", "hash-1", GW_ID, "idem-1");
            assertEquals(1, tokenHits.get());
            assertEquals("Bearer tok-1", lastAuth.get());
            assertTrue(lastTokenForm.get().contains("grant_type=client_credentials"));
            assertTrue(lastTokenForm.get().contains("scope=trustrail.consume"));

            // 2nd call gets 401 with cached tok-1, refreshes to tok-2, and retries once -> succeeds.
            client.consume("jwt-2", "hash-2", GW_ID, "idem-2");
            assertEquals(2, tokenHits.get());
            assertEquals(3, consumeHits.get());
            assertEquals("Bearer tok-2", lastAuth.get());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void f21MultiKeyRotationVerifiesOldAndNewKeysAndRejectsUnpinnedKid() throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        KeyPair k1 = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        KeyPair k2 = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        KeyPair rogue = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        String pub1 = Base64.getEncoder().encodeToString(k1.getPublic().getEncoded());
        String pub2 = Base64.getEncoder().encodeToString(k2.getPublic().getEncoded());
        String keyRingJson = mapper.writeValueAsString(Map.of("cloud-k1", pub1, "cloud-k2", pub2));

        GatewaySigner localSigner = new GatewaySigner("", "", "ignored", true);
        InMemoryConfirmationOutbox outbox = new InMemoryConfirmationOutbox();
        CloudControlPlaneClient cloud = new CloudControlPlaneClient() {
            @Override public boolean isEnabled() { return true; }
            @Override public void consume(String t, String h, String g, String k) { }
            @Override public void confirm(String d, String r, String s, String k) { }
        };
        try (DurableExecutionLedger ledger = new DurableExecutionLedger(
                tempDir.resolve("rot-ledger.json").toString(), true, outbox)) {
            MockFinanceConnector connector = new MockFinanceConnector(localSigner);
            DualRootEnforcer enforcer = new DualRootEnforcer(
                    localSigner, ledger, connector, cloud, outbox, new OutboxWorker(outbox, cloud), mapper,
                    GW_ID, ISSUER, TENANT, "cloud-k2", pub2, keyRingJson, "", "",
                    new BigDecimal("5000.00"), new BigDecimal("25000.00"),
                    new BigDecimal("25000.00"), new BigDecimal("25000.00"),
                    "USD", 300, 30, true);
            // Equal-epoch heartbeat refreshes staleness clock (N-01).
            enforcer.applyRevocation(new GatewayModels.RevocationUpdateRequest(GW_ID, TENANT, "", 1, 0));
            enforcer.applyRevocation(new GatewayModels.RevocationUpdateRequest(GW_ID, TENANT, "", 1, 0));

            long past = Instant.now().getEpochSecond() - 60;
            // Register beneficiary signed by OLD key cloud-k1 during rollover.
            String benCanonical = DualRootEnforcer.canonicalBeneficiaryUpdateInput(
                    GW_ID, TENANT, "sup-1", "acct-1", "fp-1", 1, "ACTIVE", past, past);
            String benSig = signEd25519(k1, benCanonical.getBytes(StandardCharsets.UTF_8));
            assertTrue(enforcer.applyBeneficiaryUpdate(new GatewayModels.BeneficiaryStatusUpdateRequest(
                    GW_ID, TENANT, "sup-1", "acct-1", "fp-1", 1, "ACTIVE", past, past, "cloud-k1", benSig))
                    .acknowledged());

            // Token signed by old key cloud-k1 executes.
            executeWithKey(enforcer, mapper, k1, "cloud-k1", "sup-1", "acct-1", "fp-1", "INV-K1");
            // Token signed by new key cloud-k2 executes.
            executeWithKey(enforcer, mapper, k2, "cloud-k2", "sup-1", "acct-1", "fp-1", "INV-K2");
            assertEquals(2, connector.invocationCount());

            // Unpinned kid cloud-k3 rejected with 401 and zero extra connector invocations.
            ResponseStatusException err = assertThrows(ResponseStatusException.class, () ->
                    executeWithKey(enforcer, mapper, rogue, "cloud-k3", "sup-1", "acct-1", "fp-1", "INV-ROGUE"));
            assertEquals(HttpStatus.UNAUTHORIZED, err.getStatusCode());
            assertEquals(2, connector.invocationCount());

            // Wrong key for pinned kid cloud-k1 rejected with 401.
            ResponseStatusException mismatch = assertThrows(ResponseStatusException.class, () ->
                    executeWithKey(enforcer, mapper, rogue, "cloud-k1", "sup-1", "acct-1", "fp-1", "INV-FORGED"));
            assertEquals(HttpStatus.UNAUTHORIZED, mismatch.getStatusCode());
            assertEquals(2, connector.invocationCount());
        }
    }

    @Test
    void f02CustomerLocalAllowlistBlocksUnapprovedSupplierOrFingerprintEvenWithValidCloudKey() throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        KeyPair k1 = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        String pub1 = Base64.getEncoder().encodeToString(k1.getPublic().getEncoded());
        GatewaySigner localSigner = new GatewaySigner("", "", "ignored", true);
        InMemoryConfirmationOutbox outbox = new InMemoryConfirmationOutbox();
        CloudControlPlaneClient cloud = new CloudControlPlaneClient() {
            @Override public boolean isEnabled() { return true; }
            @Override public void consume(String t, String h, String g, String k) { }
            @Override public void confirm(String d, String r, String s, String k) { }
        };
        try (DurableExecutionLedger ledger = new DurableExecutionLedger(
                tempDir.resolve("allowlist-ledger.json").toString(), true, outbox)) {
            MockFinanceConnector connector = new MockFinanceConnector(localSigner);
            DualRootEnforcer enforcer = new DualRootEnforcer(
                    localSigner, ledger, connector, cloud, outbox, new OutboxWorker(outbox, cloud), mapper,
                    GW_ID, ISSUER, TENANT, "cloud-k1", pub1, "",
                    "sup-approved", "fp-approved",
                    new BigDecimal("5000.00"), new BigDecimal("25000.00"),
                    new BigDecimal("25000.00"), new BigDecimal("25000.00"),
                    "USD", 300, 30, true);
            enforcer.applyRevocation(new GatewayModels.RevocationUpdateRequest(GW_ID, TENANT, "", 1, 0));
            long past = Instant.now().getEpochSecond() - 60;
            // Even if compromised cloud key registers attacker as ACTIVE:
            String attBen = DualRootEnforcer.canonicalBeneficiaryUpdateInput(
                    GW_ID, TENANT, "sup-attacker", "acct-att", "fp-attacker", 1, "ACTIVE", past, past);
            enforcer.applyBeneficiaryUpdate(new GatewayModels.BeneficiaryStatusUpdateRequest(
                    GW_ID, TENANT, "sup-attacker", "acct-att", "fp-attacker", 1, "ACTIVE",
                    past, past, "cloud-k1", signEd25519(k1, attBen.getBytes(StandardCharsets.UTF_8))));

            ResponseStatusException err = assertThrows(ResponseStatusException.class, () ->
                    executeWithKey(enforcer, mapper, k1, "cloud-k1", "sup-attacker", "acct-att", "fp-attacker", "INV-ATT"));
            assertEquals(HttpStatus.FORBIDDEN, err.getStatusCode());
            assertEquals(0, connector.invocationCount());

            // Approved supplier + fingerprint passes.
            String okBen = DualRootEnforcer.canonicalBeneficiaryUpdateInput(
                    GW_ID, TENANT, "sup-approved", "acct-ok", "fp-approved", 1, "ACTIVE", past, past);
            enforcer.applyBeneficiaryUpdate(new GatewayModels.BeneficiaryStatusUpdateRequest(
                    GW_ID, TENANT, "sup-approved", "acct-ok", "fp-approved", 1, "ACTIVE",
                    past, past, "cloud-k1", signEd25519(k1, okBen.getBytes(StandardCharsets.UTF_8))));
            assertEquals("SUCCEEDED",
                    executeWithKey(enforcer, mapper, k1, "cloud-k1", "sup-approved", "acct-ok", "fp-approved", "INV-OK").status());
            assertEquals(1, connector.invocationCount());
        }
    }

    @Test
    void n01StaleRevocationClockFailsClosedUntilHeartbeatRefreshes() throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        KeyPair k1 = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        String pub1 = Base64.getEncoder().encodeToString(k1.getPublic().getEncoded());
        GatewaySigner localSigner = new GatewaySigner("", "", "ignored", true);
        InMemoryConfirmationOutbox outbox = new InMemoryConfirmationOutbox();
        CloudControlPlaneClient cloud = new CloudControlPlaneClient() {
            @Override public boolean isEnabled() { return true; }
            @Override public void consume(String t, String h, String g, String k) { }
            @Override public void confirm(String d, String r, String s, String k) { }
        };
        try (DurableExecutionLedger ledger = new DurableExecutionLedger(
                tempDir.resolve("hb-ledger.json").toString(), true, outbox)) {
            MockFinanceConnector connector = new MockFinanceConnector(localSigner);
            DualRootEnforcer enforcer = new DualRootEnforcer(
                    localSigner, ledger, connector, cloud, outbox, new OutboxWorker(outbox, cloud), mapper,
                    GW_ID, ISSUER, TENANT, "cloud-k1", pub1, "", "", "",
                    new BigDecimal("5000.00"), new BigDecimal("25000.00"),
                    new BigDecimal("25000.00"), new BigDecimal("25000.00"),
                    "USD", 300, 1, true);
            long past = Instant.now().getEpochSecond() - 60;
            ledger.recordBeneficiaryState(TENANT,
                    new GatewayModels.BeneficiaryState("sup-1", "acct-1", "fp-1", 1, "ACTIVE", past, past));

            // Before any heartbeat: fails closed (503).
            ResponseStatusException before = assertThrows(ResponseStatusException.class, () ->
                    executeWithKey(enforcer, mapper, k1, "cloud-k1", "sup-1", "acct-1", "fp-1", "INV-STALE"));
            assertEquals(HttpStatus.SERVICE_UNAVAILABLE, before.getStatusCode());
            assertEquals(0, connector.invocationCount());

            // Heartbeat arrives -> refreshes clock and succeeds.
            enforcer.applyRevocation(new GatewayModels.RevocationUpdateRequest(GW_ID, TENANT, "", 1, 0));
            assertEquals("SUCCEEDED",
                    executeWithKey(enforcer, mapper, k1, "cloud-k1", "sup-1", "acct-1", "fp-1", "INV-FRESH").status());
            assertEquals(1, connector.invocationCount());
        }
    }

    private static GatewayModels.LedgerEntry executeWithKey(
            DualRootEnforcer enforcer, ObjectMapper mapper, KeyPair key, String kid,
            String supplierId, String bankAccountId, String fingerprint, String invoice) throws Exception {
        String jti = UUID.randomUUID().toString();
        Map<String, Object> action = new LinkedHashMap<>();
        action.put("supplierId", supplierId);
        action.put("bankAccountId", bankAccountId);
        action.put("beneficiaryAccountVersion", 1);
        action.put("beneficiaryFingerprint", fingerprint);
        action.put("amount", "100.00");
        action.put("currency", "USD");
        action.put("invoiceReference", invoice);
        action.put("normalizedInvoiceReference", invoice);
        Map<String, Object> env = new LinkedHashMap<>();
        env.put("schemaVersion", "1");
        env.put("tenantId", TENANT);
        env.put("entityId", "default");
        env.put("agentId", "agent-1");
        env.put("mandateId", "mnd-1");
        env.put("integrationId", GW_ID);
        env.put("policyVersion", 1);
        env.put("action", action);
        String txHash = CanonicalJson.hashPaymentEnvelope(mapper, env);
        long now = Instant.now().getEpochSecond();
        String headerJson = mapper.writeValueAsString(Map.of("alg", "EdDSA", "typ", "JWT", "kid", kid));
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", ISSUER);
        claims.put("aud", GW_ID);
        claims.put("tenant_id", TENANT);
        claims.put("decision_id", jti);
        claims.put("jti", jti);
        claims.put("agent_id", "agent-1");
        claims.put("mandate_id", "mnd-1");
        claims.put("policy_version", 1);
        claims.put("transaction_hash", txHash);
        claims.put("tenant_epoch", 1);
        claims.put("mandate_epoch", 1);
        claims.put("iat", now - 1);
        claims.put("exp", now + 120);
        Base64.Encoder b64u = Base64.getUrlEncoder().withoutPadding();
        String input = b64u.encodeToString(headerJson.getBytes(StandardCharsets.UTF_8))
                + "." + b64u.encodeToString(mapper.writeValueAsString(claims).getBytes(StandardCharsets.UTF_8));
        String jwt = input + "." + signEd25519(key, input.getBytes(StandardCharsets.US_ASCII));
        return enforcer.verifyAndExecute(new GatewayModels.ExecutePaymentRequest(jwt, txHash, env));
    }

    private static String signEd25519(KeyPair pair, byte[] payload) throws Exception {
        Signature sig = Signature.getInstance("Ed25519");
        sig.initSign(pair.getPrivate());
        sig.update(payload);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(sig.sign());
    }
}
