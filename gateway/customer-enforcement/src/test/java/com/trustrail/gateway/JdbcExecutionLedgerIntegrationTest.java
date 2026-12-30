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
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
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
 * PostgreSQL HA integration suite covering:
 * 1. Transactional outbox durability across gateway restart
 * 2. Multiple concurrent outbox confirmation workers (FOR UPDATE SKIP LOCKED)
 * 3. Duplicate delivery / idempotency & UNKNOWN -> SUCCEEDED re-arming
 * 4. Cloud outage backoff and recovery
 * 5. Hierarchical GLOBAL / ENTITY / TENANT spending-ceiling concurrency
 * 6. Rollback safety (no reservation, outbox, or epoch leak)
 * 7. DualRootEnforcer end-to-end cross-node replay & zero-connector-invocation checks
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
        jdbc.execute("TRUNCATE TABLE gateway_confirm_outbox, gateway_ledger_entries, gateway_scope_locks, gateway_ceiling_locks, gateway_epoch_floors");
    }

    @Test
    void outboxSurvivesGatewayRestartOutageAndRecoveryWithIdempotency() {
        JdbcConfirmationOutbox outbox1 = new JdbcConfirmationOutbox(jdbc);
        JdbcExecutionLedger ledger1 = new JdbcExecutionLedger(jdbc, outbox1);
        Instant now = Instant.now();
        String jti = UUID.randomUUID().toString();

        // Reserve & atomically persist SUCCEEDED + PENDING outbox row.
        GatewayModels.LedgerEntry entry = new GatewayModels.LedgerEntry(
                jti, "tenant-a", "entity-us", "mnd-1", "sha256:o1",
                new BigDecimal("1000.00"), "USD", "TR-" + jti, "EXECUTING",
                "sig", "gw-k1", now, now);
        assertTrue(Boolean.TRUE.equals(tx.execute(s ->
                ledger1.tryReserve(entry, new GatewayModels.SpendingCeilingPolicy(new BigDecimal("10000.00")), now))));
        tx.executeWithoutResult(s ->
                ledger1.updateOutcomeAndEnqueueConfirm(jti, jti, "SUCCEEDED", "TR-" + jti, true));

        // Simulate cloud outage during worker run -> stays PENDING with attempts=1.
        AtomicInteger calls = new AtomicInteger();
        CloudControlPlaneClient downCloud = new CloudControlPlaneClient() {
            @Override public boolean isEnabled() { return true; }
            @Override public void consume(String t, String h, String g, String k) { }
            @Override public void confirm(String d, String r, String s, String k) {
                calls.incrementAndGet();
                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Cloud down");
            }
        };
        OutboxWorker workerBeforeRestart = new OutboxWorker(outbox1, downCloud);
        assertEquals(0, workerBeforeRestart.runOnce(10, now.plusSeconds(1), 30));
        assertEquals(1, outbox1.find(jti).orElseThrow().attempts());
        assertEquals("PENDING", outbox1.find(jti).orElseThrow().status());

        // Simulate FULL GATEWAY RESTART: brand-new outbox + worker + scheduler instances against PostgreSQL.
        JdbcConfirmationOutbox outboxAfterRestart = new JdbcConfirmationOutbox(jdbc);
        Set<String> seenKeys = ConcurrentHashMap.newKeySet();
        CloudControlPlaneClient recoveredCloud = new CloudControlPlaneClient() {
            @Override public boolean isEnabled() { return true; }
            @Override public void consume(String t, String h, String g, String k) { }
            @Override public void confirm(String d, String r, String s, String k) {
                seenKeys.add(k);
            }
        };
        OutboxWorker workerAfterRestart = new OutboxWorker(outboxAfterRestart, recoveredCloud);
        OutboxScheduler schedulerAfterRestart = new OutboxScheduler(workerAfterRestart, outboxAfterRestart, 10);
        // Backoff is still active immediately after failure, so scheduler waits until next_attempt_at.
        schedulerAfterRestart.tick();
        assertEquals("PENDING", outboxAfterRestart.find(jti).orElseThrow().status());
        // Once backoff window elapses, OutboxScheduler.tick() recovers and delivers the confirmation.
        jdbc.update("UPDATE gateway_confirm_outbox SET next_attempt_at = now() - interval '1 second' WHERE jti = ?", jti);
        schedulerAfterRestart.tick();
        assertEquals("SENT", outboxAfterRestart.find(jti).orElseThrow().status());
        assertEquals(Set.of("gw-cnf-" + jti + "-SUCCEEDED"), seenKeys);

        // Duplicate enqueue of already SENT status is an idempotent no-op.
        outboxAfterRestart.enqueue(jti, jti, "TR-" + jti, "SUCCEEDED");
        assertEquals("SENT", outboxAfterRestart.find(jti).orElseThrow().status());
        assertEquals(0, outboxAfterRestart.countPending());
    }

    @Test
    void multipleConcurrentOutboxWorkersDeliverEachPendingRowExactlyOnce() throws Exception {
        JdbcConfirmationOutbox outbox = new JdbcConfirmationOutbox(jdbc);
        JdbcExecutionLedger ledger = new JdbcExecutionLedger(jdbc, outbox);
        Instant now = Instant.now();
        int rowCount = 12;
        for (int i = 0; i < rowCount; i++) {
            String jti = "worker-jti-" + i;
            GatewayModels.LedgerEntry entry = new GatewayModels.LedgerEntry(
                    jti, "tenant-w", "entity-w", "mnd-w", "sha256:w-" + i,
                    new BigDecimal("100.00"), "USD", "TR-" + jti, "EXECUTING",
                    "sig-" + i, "gw-k1", now, now);
            assertTrue(Boolean.TRUE.equals(tx.execute(s ->
                    ledger.tryReserve(entry, new GatewayModels.SpendingCeilingPolicy(new BigDecimal("50000.00")), now))));
            tx.executeWithoutResult(s ->
                    ledger.updateOutcomeAndEnqueueConfirm(jti, jti, "SUCCEEDED", "TR-" + jti, true));
        }

        AtomicInteger deliveries = new AtomicInteger();
        Set<String> deliveredKeys = ConcurrentHashMap.newKeySet();
        CloudControlPlaneClient cloud = new CloudControlPlaneClient() {
            @Override public boolean isEnabled() { return true; }
            @Override public void consume(String t, String h, String g, String k) { }
            @Override public void confirm(String d, String r, String s, String k) {
                deliveries.incrementAndGet();
                deliveredKeys.add(k);
            }
        };

        try (ExecutorService pool = Executors.newFixedThreadPool(4)) {
            List<Future<Integer>> futures = pool.invokeAll(java.util.stream.IntStream.range(0, 4)
                    .mapToObj(w -> (Callable<Integer>) () ->
                            new OutboxWorker(new JdbcConfirmationOutbox(jdbc), cloud).runOnce(25, now.plusSeconds(1), 60))
                    .toList());
            int totalSent = 0;
            for (Future<Integer> f : futures) {
                totalSent += f.get();
            }
            assertEquals(rowCount, totalSent);
        }
        assertEquals(rowCount, deliveries.get());
        assertEquals(rowCount, deliveredKeys.size());
        assertEquals(0, outbox.countPending());
    }

    @Test
    void hierarchicalCeilingsPreventGlobalEntityAndTenantOvershootUnderConcurrency() throws Exception {
        JdbcExecutionLedger nodeA = new JdbcExecutionLedger(jdbc);
        JdbcExecutionLedger nodeB = new JdbcExecutionLedger(jdbc);
        // ENTITY cap = $6,000, TENANT cap = $8,000, GLOBAL cap = $10,000.
        GatewayModels.SpendingCeilingPolicy policy = new GatewayModels.SpendingCeilingPolicy(
                new BigDecimal("10000.00"), new BigDecimal("6000.00"), new BigDecimal("8000.00"));
        Instant now = Instant.now();

        AtomicInteger allowed = new AtomicInteger();
        AtomicInteger rejected = new AtomicInteger();
        try (ExecutorService pool = Executors.newFixedThreadPool(10)) {
            List<Future<Void>> futures = pool.invokeAll(java.util.stream.IntStream.range(0, 10)
                    .mapToObj(i -> (Callable<Void>) () -> {
                        JdbcExecutionLedger node = (i % 2 == 0) ? nodeA : nodeB;
                        GatewayModels.LedgerEntry entry = new GatewayModels.LedgerEntry(
                                UUID.randomUUID().toString(), "tenant-hier", "entity-eu", "mnd-h", "sha256:h-" + i,
                                new BigDecimal("2500.00"), "USD", "REF-H-" + i, "EXECUTING",
                                "sig-" + i, "gw-k1", now, now);
                        try {
                            boolean reserved = Boolean.TRUE.equals(tx.execute(s ->
                                    node.tryReserve(entry, policy, now)));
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
        // Only 2 x $2,500 = $5,000 fits inside ENTITY ceiling of $6,000!
        assertEquals(2, allowed.get());
        assertEquals(8, rejected.get());

        // Different entity ("entity-us") on same tenant can spend $2,500 ($7,500 <= TENANT $8,000),
        // but a second $2,500 ($10,000 > TENANT $8,000) is blocked!
        GatewayModels.LedgerEntry us1 = new GatewayModels.LedgerEntry(
                UUID.randomUUID().toString(), "tenant-hier", "entity-us", "mnd-h", "sha256:us-1",
                new BigDecimal("2500.00"), "USD", "REF-US-1", "EXECUTING", "sig", "gw-k1", now, now);
        assertTrue(Boolean.TRUE.equals(tx.execute(s -> nodeA.tryReserve(us1, policy, now))));
        GatewayModels.LedgerEntry us2 = new GatewayModels.LedgerEntry(
                UUID.randomUUID().toString(), "tenant-hier", "entity-us", "mnd-h", "sha256:us-2",
                new BigDecimal("2500.00"), "USD", "REF-US-2", "EXECUTING", "sig", "gw-k1", now, now);
        assertThrows(IllegalStateException.class, () -> tx.execute(s -> nodeB.tryReserve(us2, policy, now)));
    }

    @Test
    void beneficiaryRevocationStatePropagatesAcrossNodesAndPreventsRollback() {
        JdbcConfirmationOutbox outbox = new JdbcConfirmationOutbox(jdbc);
        JdbcExecutionLedger nodeA = new JdbcExecutionLedger(jdbc, outbox);
        JdbcExecutionLedger nodeB = new JdbcExecutionLedger(jdbc, outbox);
        String tenantId = "tenant-ben-" + UUID.randomUUID();
        String baId = "ba-" + UUID.randomUUID();

        // Node A records PENDING v2 change -> Node B immediately observes it.
        tx.executeWithoutResult(s -> nodeA.recordBeneficiaryState(
                tenantId, new GatewayModels.BeneficiaryState("sup-1", baId, "fp-v2", 2, "PENDING", 0L, 1700000100L)));
        assertEquals("PENDING", nodeB.findBeneficiaryState(tenantId, baId).orElseThrow().status());
        assertEquals(2, nodeB.findBeneficiaryState(tenantId, baId).orElseThrow().accountVersion());

        // Exact duplicate update is idempotent (no error).
        tx.executeWithoutResult(s -> nodeB.recordBeneficiaryState(
                tenantId, new GatewayModels.BeneficiaryState("sup-1", baId, "fp-v2", 2, "PENDING", 0L, 1700000105L)));

        // Conflicting non-revocation update at same version MUST fail closed.
        assertThrows(IllegalStateException.class, () -> tx.executeWithoutResult(s -> nodeB.recordBeneficiaryState(
                tenantId, new GatewayModels.BeneficiaryState("sup-1", baId, "fp-evil", 2, "ACTIVE", 0L, 1700000110L))));

        // Stale rollback (v1 < v2) on Node B MUST fail closed.
        assertThrows(IllegalStateException.class, () -> tx.executeWithoutResult(s -> nodeB.recordBeneficiaryState(
                tenantId, new GatewayModels.BeneficiaryState("sup-1", baId, "fp-v1", 1, "ACTIVE", 0L, 1700000200L))));

        // Revoke at v2 on Node B -> Node A sees REVOKED and cannot revert to ACTIVE even at v3.
        tx.executeWithoutResult(s -> nodeB.recordBeneficiaryState(
                tenantId, new GatewayModels.BeneficiaryState("sup-1", baId, "fp-v2", 2, "REVOKED", 0L, 1700000300L)));
        assertEquals("REVOKED", nodeA.findBeneficiaryState(tenantId, baId).orElseThrow().status());
        assertThrows(IllegalStateException.class, () -> tx.executeWithoutResult(s -> nodeA.recordBeneficiaryState(
                tenantId, new GatewayModels.BeneficiaryState("sup-1", baId, "fp-v2", 3, "ACTIVE", 0L, 1700000400L))));
    }

    @Test
    void transactionRollbackLeavesNoReservationOutboxOrEpochLeak() {
        JdbcConfirmationOutbox outbox = new JdbcConfirmationOutbox(jdbc);
        JdbcExecutionLedger nodeA = new JdbcExecutionLedger(jdbc, outbox);
        JdbcExecutionLedger nodeB = new JdbcExecutionLedger(jdbc, outbox);
        Instant now = Instant.now();
        String rolledBackJti = UUID.randomUUID().toString();

        assertThrows(RuntimeException.class, () -> tx.executeWithoutResult(status -> {
            GatewayModels.LedgerEntry entry = new GatewayModels.LedgerEntry(
                    rolledBackJti, "tenant-rb", "entity-rb", "mnd-rb", "sha256:rb-1",
                    new BigDecimal("5000.00"), "USD", "REF-RB", "EXECUTING",
                    "sig-rb", "gw-k1", now, now);
            assertTrue(nodeA.tryReserve(entry, new GatewayModels.SpendingCeilingPolicy(new BigDecimal("10000.00")), now));
            nodeA.updateOutcomeAndEnqueueConfirm(rolledBackJti, rolledBackJti, "SUCCEEDED", "REF-RB", true);
            nodeA.advanceEpochs("tenant-rb", 9, "mnd-rb", 6);
            throw new RuntimeException("Simulated DB failure triggering rollback");
        }));

        assertTrue(nodeB.find(rolledBackJti).isEmpty());
        assertTrue(outbox.find(rolledBackJti).isEmpty());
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

        JdbcConfirmationOutbox outboxA = new JdbcConfirmationOutbox(jdbc);
        JdbcConfirmationOutbox outboxB = new JdbcConfirmationOutbox(jdbc);
        DualRootEnforcer nodeA = new DualRootEnforcer(
                localSigner, new JdbcExecutionLedger(jdbc, outboxA), connector, noopCloud,
                outboxA, new OutboxWorker(outboxA, noopCloud), objectMapper,
                "gateway-ha", "trustrail-test", "tenant-ha-pin", "cloud-k1", cloudPub,
                new BigDecimal("5000.00"),
                new BigDecimal("6000.00"), new BigDecimal("6000.00"), new BigDecimal("6000.00"),
                "USD", 300, 30, true);
        DualRootEnforcer nodeB = new DualRootEnforcer(
                localSigner, new JdbcExecutionLedger(jdbc, outboxB), connector, noopCloud,
                outboxB, new OutboxWorker(outboxB, noopCloud), objectMapper,
                "gateway-ha", "trustrail-test", "tenant-ha-pin", "cloud-k1", cloudPub,
                new BigDecimal("5000.00"),
                new BigDecimal("6000.00"), new BigDecimal("6000.00"), new BigDecimal("6000.00"),
                "USD", 300, 30, true);
        nodeA.applyRevocation(new GatewayModels.RevocationUpdateRequest("gateway-ha", "tenant-ha-pin", "", 1, 0));
        nodeB.applyRevocation(new GatewayModels.RevocationUpdateRequest("gateway-ha", "tenant-ha-pin", "", 1, 0));
        long past = Instant.now().getEpochSecond() - 60;
        tx.executeWithoutResult(s -> new JdbcExecutionLedger(jdbc, outboxA).recordBeneficiaryState(
                "tenant-ha-pin",
                new GatewayModels.BeneficiaryState("sup-1", "acct-1", "fp-verified-ha", 1, "ACTIVE", past, past)));

        String jti1 = UUID.randomUUID().toString();
        Map<String, Object> env1 = envelope("tenant-ha-pin", "entity-1", "gateway-ha", "4000.00", "INV-HA-1");
        String hash1 = CanonicalJson.hashPaymentEnvelope(objectMapper, env1);
        String tok1 = signToken(objectMapper, cloudKey, "cloud-k1", "trustrail-test", "gateway-ha",
                "tenant-ha-pin", "mnd-1", jti1, hash1, 1, 1);
        GatewayModels.ExecutePaymentRequest req1 = new GatewayModels.ExecutePaymentRequest(tok1, hash1, env1);
        assertEquals("SUCCEEDED", nodeA.verifyAndExecute(req1).status());
        assertEquals(1, connector.invocationCount());
        assertEquals("SENT", outboxA.find(jti1).orElseThrow().status());

        // Cross-node replay rejected (409) with ZERO extra connector calls.
        ResponseStatusException replayErr = assertThrows(ResponseStatusException.class, () -> nodeB.verifyAndExecute(req1));
        assertEquals(HttpStatus.CONFLICT, replayErr.getStatusCode());
        assertEquals(1, connector.invocationCount());

        // Cross-node over-ceiling rejected (403) with ZERO extra connector calls.
        String jti2 = UUID.randomUUID().toString();
        Map<String, Object> env2 = envelope("tenant-ha-pin", "entity-1", "gateway-ha", "3000.00", "INV-HA-2");
        String hash2 = CanonicalJson.hashPaymentEnvelope(objectMapper, env2);
        String tok2 = signToken(objectMapper, cloudKey, "cloud-k1", "trustrail-test", "gateway-ha",
                "tenant-ha-pin", "mnd-1", jti2, hash2, 1, 1);
        ResponseStatusException capErr = assertThrows(ResponseStatusException.class,
                () -> nodeB.verifyAndExecute(new GatewayModels.ExecutePaymentRequest(tok2, hash2, env2)));
        assertEquals(HttpStatus.FORBIDDEN, capErr.getStatusCode());
        assertEquals(1, connector.invocationCount());
    }

    @Test
    void outboxTransitionsToDeadLetterAfterMaxAttemptsAndSurvivesRestartForMonitoring() {
        JdbcConfirmationOutbox outbox = new JdbcConfirmationOutbox(jdbc);
        JdbcExecutionLedger ledger = new JdbcExecutionLedger(jdbc, outbox);
        Instant now = Instant.now();
        String jti = "dlq-jti-1";
        GatewayModels.LedgerEntry entry = new GatewayModels.LedgerEntry(
                jti, "tenant-dlq", "entity-dlq", "mnd-dlq", "sha256:dlq-1",
                new BigDecimal("100.00"), "USD", "TR-" + jti, "EXECUTING",
                "sig", "gw-k1", now, now);
        assertTrue(Boolean.TRUE.equals(tx.execute(s ->
                ledger.tryReserve(entry, new GatewayModels.SpendingCeilingPolicy(new BigDecimal("10000.00")), now))));
        tx.executeWithoutResult(s ->
                ledger.updateOutcomeAndEnqueueConfirm(jti, jti, "SUCCEEDED", "TR-" + jti, true));

        // Lower max_attempts to 2 so test verifies DEAD_LETTER transition quickly.
        jdbc.update("UPDATE gateway_confirm_outbox SET max_attempts = 2 WHERE jti = ?", jti);

        CloudControlPlaneClient alwaysDown = new CloudControlPlaneClient() {
            @Override public boolean isEnabled() { return true; }
            @Override public void consume(String t, String h, String g, String k) { }
            @Override public void confirm(String d, String r, String s, String k) {
                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Persistent cloud outage");
            }
        };
        OutboxWorker worker = new OutboxWorker(outbox, alwaysDown);
        assertEquals(0, worker.runOnce(10, now.plusSeconds(1), 1));
        assertEquals("PENDING", outbox.find(jti).orElseThrow().status());
        assertEquals(0, worker.runOnce(10, now.plusSeconds(60), 1));

        // Simulate restart: new outbox instance sees DEAD_LETTER record and OutboxScheduler emits CRITICAL alert.
        JdbcConfirmationOutbox afterRestart = new JdbcConfirmationOutbox(jdbc);
        assertEquals(1L, afterRestart.countDeadLetter());
        assertEquals(0L, afterRestart.countPending());
        List<GatewayModels.OutboxRecord> dlq = afterRestart.listDeadLetter(10);
        assertEquals(1, dlq.size());
        assertEquals(jti, dlq.getFirst().jti());
        assertEquals("DEAD_LETTER", dlq.getFirst().status());

        ch.qos.logback.classic.Logger logger =
                (ch.qos.logback.classic.Logger) org.slf4j.LoggerFactory.getLogger(OutboxScheduler.class);
        ch.qos.logback.core.read.ListAppender<ch.qos.logback.classic.spi.ILoggingEvent> appender =
                new ch.qos.logback.core.read.ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            new OutboxScheduler(new OutboxWorker(afterRestart, alwaysDown), afterRestart, 10).tick();
            assertTrue(appender.list.stream().anyMatch(e ->
                    e.getLevel() == ch.qos.logback.classic.Level.ERROR
                            && e.getFormattedMessage().contains("CRITICAL")
                            && e.getFormattedMessage().contains("DEAD_LETTER")));
        } finally {
            logger.detachAppender(appender);
        }

        // Controlled manual recovery requeues DEAD_LETTER -> PENDING preserving original idempotency key.
        Instant requeueAt = Instant.now().minusSeconds(1);
        assertTrue(afterRestart.requeueDeadLetter(jti, "oncall-ops", "INC-42 cloud back online", requeueAt));
        assertFalse(afterRestart.requeueDeadLetter(jti, "oncall-ops", "duplicate requeue", requeueAt.plusSeconds(1)));
        GatewayModels.OutboxRecord requeued = afterRestart.find(jti).orElseThrow();
        assertEquals("PENDING", requeued.status());
        assertEquals(0, requeued.attempts());
        assertEquals("gw-cnf-" + jti + "-SUCCEEDED", requeued.idempotencyKey());
        assertTrue(requeued.lastError().contains("oncall-ops"));

        // Recovered cloud delivers confirmation cleanly on next scheduler tick.
        AtomicInteger confirmCalls = new AtomicInteger();
        CloudControlPlaneClient recovered = new CloudControlPlaneClient() {
            @Override public boolean isEnabled() { return true; }
            @Override public void consume(String t, String h, String g, String k) { }
            @Override public void confirm(String d, String r, String s, String k) {
                confirmCalls.incrementAndGet();
            }
        };
        new OutboxScheduler(new OutboxWorker(afterRestart, recovered), afterRestart, 10).tick();
        assertEquals(1, confirmCalls.get());
        assertEquals("SENT", afterRestart.find(jti).orElseThrow().status());
        assertFalse(afterRestart.requeueDeadLetter(jti, "oncall-ops", "cannot requeue SENT", now.plusSeconds(130)));
    }

    private static Map<String, Object> envelope(
            String tenantId, String entityId, String gatewayId, String amount, String invoiceRef) {
        Map<String, Object> action = new LinkedHashMap<>();
        action.put("type", "INVOICE_PAYMENT");
        action.put("supplierId", "sup-1");
        action.put("bankAccountId", "acct-1");
        action.put("beneficiaryFingerprint", "fp-verified-ha");
        action.put("beneficiaryAccountVersion", 1);
        action.put("invoiceReference", invoiceRef);
        action.put("normalizedInvoiceReference", invoiceRef.toLowerCase(java.util.Locale.ROOT));
        action.put("amount", amount);
        action.put("currency", "USD");
        action.put("rail", "BANK_TRANSFER");
        action.put("feeBearer", "SHA");
        Map<String, Object> env = new LinkedHashMap<>();
        env.put("schemaVersion", "1");
        env.put("tenantId", tenantId);
        env.put("entityId", entityId);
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
