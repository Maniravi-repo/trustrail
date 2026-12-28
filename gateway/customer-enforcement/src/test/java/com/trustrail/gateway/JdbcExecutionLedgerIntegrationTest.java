package com.trustrail.gateway;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;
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

import com.fasterxml.jackson.databind.ObjectMapper;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

/**
 * Multi-node HA linearizability test verifying two independent gateway replicas
 * sharing PostgreSQL cannot overspend a daily ceiling, replay a jti receipt,
 * leak rolled-back state, or invoke the downstream connector on rejected requests.
 */
class JdbcExecutionLedgerIntegrationTest {

    private static final String TEST_DB = "trustrail_gateway_test";
    private static JdbcTemplate jdbc;
    private static TransactionTemplate tx;

    @BeforeAll
    static void setUpDatabase() {
        String host = System.getProperty("trustrail.test.pg.host", "localhost");
        String port = System.getProperty("trustrail.test.pg.port", "5432");
        String user = System.getProperty("trustrail.test.pg.admin-user", "trustrail");
        String pass = System.getProperty("trustrail.test.pg.admin-password", "trustrail_local_only");
        boolean requirePg = "true".equalsIgnoreCase(System.getenv("TRUSTRAIL_REQUIRE_PG_TESTS"))
                || "true".equalsIgnoreCase(System.getenv("CI"));
        try (Connection conn = DriverManager.getConnection("jdbc:postgresql://" + host + ":" + port + "/postgres", user, pass);
             Statement stmt = conn.createStatement()) {
            stmt.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '"
                    + TEST_DB + "' AND pid <> pg_backend_pid()");
            stmt.execute("DROP DATABASE IF EXISTS " + TEST_DB);
            stmt.execute("CREATE DATABASE " + TEST_DB);
        } catch (Exception e) {
            if (requirePg) {
                throw new IllegalStateException("PostgreSQL is required in CI for JdbcExecutionLedgerIntegrationTest", e);
            }
            Assumptions.assumeTrue(false, "PostgreSQL not available: " + e.getMessage());
        }
        DriverManagerDataSource ds = new DriverManagerDataSource(
                "jdbc:postgresql://" + host + ":" + port + "/" + TEST_DB, user, pass);
        Flyway.configure().dataSource(ds).locations("classpath:db/migration").load().migrate();
        jdbc = new JdbcTemplate(ds);
        tx = new TransactionTemplate(new DataSourceTransactionManager(ds));
    }

    @BeforeEach
    void clean() {
        jdbc.execute("TRUNCATE TABLE gateway_ledger_entries, gateway_ceiling_locks, gateway_epoch_floors");
    }

    @Test
    void twoGatewayNodesCannotOverspendDailyCeilingOrReplayAcrossNodes() throws Exception {
        JdbcExecutionLedger nodeA = new JdbcExecutionLedger(jdbc);
        JdbcExecutionLedger nodeB = new JdbcExecutionLedger(jdbc);
        BigDecimal dailyCeiling = new BigDecimal("10000.00");
        Instant now = Instant.now();

        AtomicInteger allowed = new AtomicInteger();
        AtomicInteger rejected = new AtomicInteger();
        try (ExecutorService pool = Executors.newFixedThreadPool(10)) {
            List<Future<Void>> futures = pool.invokeAll(java.util.stream.IntStream.range(0, 10)
                    .mapToObj(i -> (Callable<Void>) () -> {
                        JdbcExecutionLedger node = (i % 2 == 0) ? nodeA : nodeB;
                        // Even with invented per-request tenant IDs, the global daily ceiling must hold.
                        GatewayModels.LedgerEntry entry = new GatewayModels.LedgerEntry(
                                UUID.randomUUID().toString(), "tenant-ha-" + i, "mnd-ha", "sha256:tx-" + i,
                                new BigDecimal("4000.00"), "USD", "REF-" + i, "EXECUTING",
                                "sig-" + i, "gw-key-1", now, now);
                        try {
                            boolean reserved = Boolean.TRUE.equals(tx.execute(s ->
                                    node.tryReserve(entry, dailyCeiling, now)));
                            if (reserved) {
                                allowed.incrementAndGet();
                            } else {
                                rejected.incrementAndGet();
                            }
                        } catch (IllegalStateException ex) {
                            rejected.incrementAndGet();
                        }
                        return null;
                    })
                    .toList());
            for (Future<Void> f : futures) {
                f.get();
            }
        }
        // Only 2 x $4,000 = $8,000 fits inside $10,000 daily ceiling across BOTH replicas.
        assertEquals(2, allowed.get());
        assertEquals(8, rejected.get());

        // Cross-node jti replay is rejected.
        String sharedJti = UUID.randomUUID().toString();
        GatewayModels.LedgerEntry first = new GatewayModels.LedgerEntry(
                sharedJti, "tenant-replay", "mnd-1", "sha256:r1",
                new BigDecimal("100.00"), "USD", "REF-R1", "CONSUMED", "sig", "gw-key-1", now, now);
        assertTrue(Boolean.TRUE.equals(tx.execute(s -> nodeA.tryReserve(first, dailyCeiling, now))));
        assertFalse(Boolean.TRUE.equals(tx.execute(s -> nodeB.tryReserve(first, dailyCeiling, now))));

        // Tenant and mandate epoch bumps on nodeA are immediately visible on nodeB.
        tx.executeWithoutResult(s -> nodeA.advanceEpochs("tenant-ha", 7, "mnd-ha", 4));
        assertEquals(7L, nodeB.tenantEpochFloor("tenant-ha"));
        assertEquals(4L, nodeB.mandateEpochFloor("mnd-ha"));
    }

    @Test
    void transactionRollbackLeavesNoReservationOrEpochLeak() {
        JdbcExecutionLedger nodeA = new JdbcExecutionLedger(jdbc);
        JdbcExecutionLedger nodeB = new JdbcExecutionLedger(jdbc);
        BigDecimal dailyCeiling = new BigDecimal("10000.00");
        Instant now = Instant.now();
        String rolledBackJti = UUID.randomUUID().toString();

        assertThrows(RuntimeException.class, () -> tx.executeWithoutResult(status -> {
            GatewayModels.LedgerEntry entry = new GatewayModels.LedgerEntry(
                    rolledBackJti, "tenant-rb", "mnd-rb", "sha256:rb-1",
                    new BigDecimal("5000.00"), "USD", "REF-RB", "EXECUTING",
                    "sig-rb", "gw-key-1", now, now);
            assertTrue(nodeA.tryReserve(entry, dailyCeiling, now));
            nodeA.advanceEpochs("tenant-rb", 9, "mnd-rb", 6);
            throw new RuntimeException("Simulated database/post-step failure triggering rollback");
        }));

        assertTrue(nodeB.find(rolledBackJti).isEmpty());
        assertEquals(1L, nodeB.tenantEpochFloor("tenant-rb"));
        assertEquals(1L, nodeB.mandateEpochFloor("mnd-rb"));
    }

    @Test
    void dualRootEnforcerWithPostgresBlocksCrossNodeReplayAndCeilingWithZeroExtraConnectorCalls() throws Exception {
        ObjectMapper objectMapper = new ObjectMapper();
        KeyPair cloudKey = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        String cloudPub = Base64.getEncoder().encodeToString(cloudKey.getPublic().getEncoded());
        GatewaySigner localSigner = new GatewaySigner("", "", "ignored", true);
        MockFinanceConnector connector = new MockFinanceConnector(localSigner);
        CloudControlPlaneClient noopCloud = new CloudControlPlaneClient() {
            @Override public boolean isEnabled() { return true; }
            @Override public void consume(String t, String h, String g, String k) { }
            @Override public void confirm(String d, String r, String s, String k) { }
        };

        JdbcExecutionLedger ledgerA = new JdbcExecutionLedger(jdbc);
        JdbcExecutionLedger ledgerB = new JdbcExecutionLedger(jdbc);
        DualRootEnforcer nodeA = new DualRootEnforcer(
                localSigner, ledgerA, connector, noopCloud, objectMapper,
                "gateway-ha", "trustrail-test", "tenant-ha-pin", "cloud-k1", cloudPub,
                new BigDecimal("5000.00"), new BigDecimal("6000.00"), "USD", 300, 30, true);
        DualRootEnforcer nodeB = new DualRootEnforcer(
                localSigner, ledgerB, connector, noopCloud, objectMapper,
                "gateway-ha", "trustrail-test", "tenant-ha-pin", "cloud-k1", cloudPub,
                new BigDecimal("5000.00"), new BigDecimal("6000.00"), "USD", 300, 30, true);
        nodeA.applyRevocation(new GatewayModels.RevocationUpdateRequest("tenant-ha-pin", "", 1, 0));
        nodeB.applyRevocation(new GatewayModels.RevocationUpdateRequest("tenant-ha-pin", "", 1, 0));

        // 1. Valid $4,000 executes once on nodeA.
        String jti1 = UUID.randomUUID().toString();
        Map<String, Object> env1 = envelope(objectMapper, "tenant-ha-pin", "gateway-ha", "4000.00", "INV-HA-1");
        String hash1 = CanonicalJson.hashPaymentEnvelope(objectMapper, env1);
        String tok1 = signToken(objectMapper, cloudKey, "cloud-k1", "trustrail-test", "gateway-ha",
                "tenant-ha-pin", "mnd-1", jti1, hash1, 1, 1);
        GatewayModels.ExecutePaymentRequest req1 = new GatewayModels.ExecutePaymentRequest(tok1, hash1, env1);
        assertEquals("SUCCEEDED", nodeA.verifyAndExecute(req1).status());
        assertEquals(1, connector.invocationCount());

        // 2. Cross-node replay of jti1 on nodeB is rejected (409) with ZERO extra connector calls.
        ResponseStatusException replayErr = assertThrows(ResponseStatusException.class, () -> nodeB.verifyAndExecute(req1));
        assertEquals(HttpStatus.CONFLICT, replayErr.getStatusCode());
        assertEquals(1, connector.invocationCount());

        // 3. New $3,000 request on nodeB exceeds shared $6,000 daily ceiling (403) with ZERO extra connector calls.
        String jti2 = UUID.randomUUID().toString();
        Map<String, Object> env2 = envelope(objectMapper, "tenant-ha-pin", "gateway-ha", "3000.00", "INV-HA-2");
        String hash2 = CanonicalJson.hashPaymentEnvelope(objectMapper, env2);
        String tok2 = signToken(objectMapper, cloudKey, "cloud-k1", "trustrail-test", "gateway-ha",
                "tenant-ha-pin", "mnd-1", jti2, hash2, 1, 1);
        ResponseStatusException capErr = assertThrows(ResponseStatusException.class,
                () -> nodeB.verifyAndExecute(new GatewayModels.ExecutePaymentRequest(tok2, hash2, env2)));
        assertEquals(HttpStatus.FORBIDDEN, capErr.getStatusCode());
        assertEquals(1, connector.invocationCount());
    }

    private static Map<String, Object> envelope(
            ObjectMapper om, String tenantId, String gatewayId, String amount, String invoiceRef) {
        Map<String, Object> action = new LinkedHashMap<>();
        action.put("type", "INVOICE_PAYMENT");
        action.put("supplierId", "sup-1");
        action.put("bankAccountId", "acct-1");
        action.put("beneficiaryFingerprint", "fp-verified-ha");
        action.put("invoiceReference", invoiceRef);
        action.put("normalizedInvoiceReference", invoiceRef.toLowerCase(java.util.Locale.ROOT));
        action.put("amount", amount);
        action.put("currency", "USD");
        action.put("rail", "BANK_TRANSFER");
        action.put("feeBearer", "SHA");
        Map<String, Object> env = new LinkedHashMap<>();
        env.put("schemaVersion", "1");
        env.put("tenantId", tenantId);
        env.put("agentId", "agent-1");
        env.put("mandateId", "mnd-1");
        env.put("mandateVersion", 1);
        env.put("policyVersion", 1);
        env.put("integrationId", gatewayId);
        env.put("action", action);
        env.put("context", Map.of());
        return env;
    }

    private static String signToken(
            ObjectMapper om, KeyPair pair, String kid, String iss, String aud,
            String tenantId, String mandateId, String jti, String txHash,
            long tenantEpoch, long mandateEpoch) throws Exception {
        long now = Instant.now().getEpochSecond();
        String header = Base64.getUrlEncoder().withoutPadding().encodeToString(
                om.writeValueAsBytes(Map.of("alg", "EdDSA", "typ", "JWT", "kid", kid)));
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", iss);
        claims.put("aud", aud);
        claims.put("tenant_id", tenantId);
        claims.put("agent_id", "agent-1");
        claims.put("mandate_id", mandateId);
        claims.put("decision_id", jti);
        claims.put("policy_version", 1);
        claims.put("transaction_hash", txHash);
        claims.put("jti", jti);
        claims.put("tenant_epoch", tenantEpoch);
        claims.put("mandate_epoch", mandateEpoch);
        claims.put("iat", now);
        claims.put("exp", now + 120);
        String payload = Base64.getUrlEncoder().withoutPadding().encodeToString(om.writeValueAsBytes(claims));
        String input = header + "." + payload;
        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(pair.getPrivate());
        signer.update(input.getBytes(StandardCharsets.US_ASCII));
        return input + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(signer.sign());
    }
}
