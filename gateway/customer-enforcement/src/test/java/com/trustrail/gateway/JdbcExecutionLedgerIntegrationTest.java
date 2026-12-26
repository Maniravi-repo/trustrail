package com.trustrail.gateway;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;

import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Multi-node HA linearizability test verifying two independent gateway replicas
 * sharing PostgreSQL cannot overspend a daily ceiling or replay a jti receipt.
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
        try (Connection conn = DriverManager.getConnection("jdbc:postgresql://" + host + ":" + port + "/postgres", user, pass);
             Statement stmt = conn.createStatement()) {
            stmt.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '"
                    + TEST_DB + "' AND pid <> pg_backend_pid()");
            stmt.execute("DROP DATABASE IF EXISTS " + TEST_DB);
            stmt.execute("CREATE DATABASE " + TEST_DB);
        } catch (Exception e) {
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

        // Epoch bump on nodeA is immediately visible on nodeB.
        tx.executeWithoutResult(s -> nodeA.advanceEpochs("tenant-ha", 7, "mnd-ha", 4));
        assertEquals(7L, nodeB.tenantEpochFloor("tenant-ha"));
        assertEquals(4L, nodeB.mandateEpochFloor("mnd-ha"));
    }
}
