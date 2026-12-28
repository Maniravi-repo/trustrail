package com.trustrail.gateway;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

class OperationalResilienceTest {

    @TempDir
    Path tempDir;

    @Test
    void deadLetterWebhookSignsPayloadDeduplicatesByCooldownRealertsOnIncreaseAndNeverRedirects() throws Exception {
        ObjectMapper om = new ObjectMapper();
        assertThrows(IllegalArgumentException.class,
                () -> new DeadLetterAlertDispatcher(om, "gw-1", "http://alerts.example.com", "sec", 60));
        assertThrows(IllegalArgumentException.class,
                () -> new DeadLetterAlertDispatcher(om, "gw-1", "https://user:pass@alerts.example.com", "sec", 60));

        AtomicInteger hits = new AtomicInteger();
        AtomicInteger redirectHits = new AtomicInteger();
        AtomicInteger status = new AtomicInteger(200);
        AtomicReference<String> lastSig = new AtomicReference<>();
        AtomicReference<String> lastTs = new AtomicReference<>();
        AtomicReference<String> lastBody = new AtomicReference<>();

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int port = server.getAddress().getPort();
        server.createContext("/alert", exchange -> {
            hits.incrementAndGet();
            lastSig.set(exchange.getRequestHeaders().getFirst("X-TrustRail-Signature"));
            lastTs.set(exchange.getRequestHeaders().getFirst("X-TrustRail-Timestamp"));
            lastBody.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            int code = status.get();
            if (code == 302) {
                exchange.getResponseHeaders().add("Location", "http://127.0.0.1:" + port + "/steal");
            }
            exchange.sendResponseHeaders(code, -1);
            exchange.close();
        });
        server.createContext("/steal", exchange -> {
            redirectHits.incrementAndGet();
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        server.start();
        try {
            String secret = "webhook-hmac-secret-2026";
            DeadLetterAlertDispatcher dispatcher = new DeadLetterAlertDispatcher(
                    om, "gw-ops-1", "http://127.0.0.1:" + port + "/alert", secret, 300, true);
            InMemoryConfirmationOutbox outbox = new InMemoryConfirmationOutbox();
            exhaustToDeadLetter(outbox, "jti-dlq-a");

            Instant t0 = Instant.parse("2026-12-28T10:00:00Z");
            assertTrue(dispatcher.notifyIfNeeded(outbox, 1, 0, t0));
            assertEquals(1, hits.get());
            String expectedSig = "sha256=" + DeadLetterAlertDispatcher.hmacSha256Hex(
                    secret, lastTs.get() + "." + lastBody.get());
            assertEquals(expectedSig, lastSig.get());
            assertTrue(lastBody.get().contains("\"gatewayId\":\"gw-ops-1\""));
            assertTrue(lastBody.get().contains("\"jti\":\"jti-dlq-a\""));

            // Inside cooldown with same count -> suppressed.
            assertFalse(dispatcher.notifyIfNeeded(outbox, 1, 0, t0.plusSeconds(60)));
            assertEquals(1, hits.get());

            // Count increased -> immediately re-alerts even inside cooldown.
            exhaustToDeadLetter(outbox, "jti-dlq-b");
            assertTrue(dispatcher.notifyIfNeeded(outbox, 2, 0, t0.plusSeconds(90)));
            assertEquals(2, hits.get());

            // After cooldown elapsed -> alerts again.
            assertTrue(dispatcher.notifyIfNeeded(outbox, 2, 0, t0.plusSeconds(400)));
            assertEquals(3, hits.get());

            // Reset when dead-letter count clears to 0.
            assertFalse(dispatcher.notifyIfNeeded(outbox, 0, 0, t0.plusSeconds(410)));

            // HTTP 302 redirect is never followed; HTTP 500 returns false safely.
            status.set(302);
            assertFalse(dispatcher.notifyIfNeeded(outbox, 1, 0, t0.plusSeconds(420)));
            assertEquals(0, redirectHits.get());
            status.set(500);
            assertFalse(dispatcher.notifyIfNeeded(outbox, 1, 0, t0.plusSeconds(421)));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void manualRecoveryRequeuesOnlyDeadLetterWithAuditNoteAndListsUncertainExecutions() throws Exception {
        InMemoryConfirmationOutbox outbox = new InMemoryConfirmationOutbox();
        try (DurableExecutionLedger ledger = new DurableExecutionLedger(
                tempDir.resolve("ops-ledger.json").toString(), true, outbox)) {
            GatewaySigner localSigner = new GatewaySigner("", "", "ignored", true);
            var cloudPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
            String cloudPub = Base64.getEncoder().encodeToString(cloudPair.getPublic().getEncoded());
            CloudControlPlaneClient noopCloud = new CloudControlPlaneClient() {
                @Override public boolean isEnabled() { return true; }
                @Override public void consume(String t, String h, String g, String k) { }
                @Override public void confirm(String d, String r, String s, String k) { }
            };
            DualRootEnforcer enforcer = new DualRootEnforcer(
                    localSigner, ledger, new MockFinanceConnector(localSigner), noopCloud,
                    outbox, new OutboxWorker(outbox, noopCloud), new ObjectMapper(),
                    "gw-ops", "iss", "tenant-1", "k1", cloudPub,
                    new BigDecimal("5000.00"),
                    new BigDecimal("10000.00"), new BigDecimal("10000.00"), new BigDecimal("10000.00"),
                    "USD", 300, 30, true);
            GatewayController controller = new GatewayController(enforcer, ledger, outbox, "exec-tok", "rev-tok");

            Instant t1 = Instant.parse("2026-12-28T09:00:00Z");
            Instant t2 = Instant.parse("2026-12-28T09:05:00Z");
            ledger.tryReserve(new GatewayModels.LedgerEntry("jti-ok", "tenant-1", "e1", "m1", "h1",
                    new BigDecimal("10.00"), "USD", "TR-ok", "SUCCEEDED", "s", "k", t1, t1),
                    new BigDecimal("10000.00"), t1);
            ledger.tryReserve(new GatewayModels.LedgerEntry("jti-unk", "tenant-1", "e1", "m1", "h2",
                    new BigDecimal("20.00"), "USD", "TR-unk", "UNKNOWN", "s", "k", t2, t2),
                    new BigDecimal("10000.00"), t2);
            ledger.tryReserve(new GatewayModels.LedgerEntry("jti-exec", "tenant-1", "e1", "m1", "h3",
                    new BigDecimal("30.00"), "USD", "TR-exec", "EXECUTING", "s", "k", t1, t1),
                    new BigDecimal("10000.00"), t1);

            List<GatewayModels.LedgerEntry> uncertain = controller.listUncertainExecutions("exec-tok", 10);
            assertEquals(List.of("jti-exec", "jti-unk"),
                    uncertain.stream().map(GatewayModels.LedgerEntry::jti).toList());

            exhaustToDeadLetter(outbox, "jti-dlq-1");
            outbox.enqueue("jti-sent-1", "jti-sent-1", "TR-s", "SUCCEEDED");
            outbox.markSent("jti-sent-1", t2);

            // Missing operatorId/reason rejected (422).
            assertEquals(HttpStatus.UNPROCESSABLE_ENTITY, assertThrows(ResponseStatusException.class,
                    () -> controller.requeueDeadLetter("exec-tok", "jti-dlq-1",
                            new GatewayModels.RequeueDeadLetterRequest(" ", "retry"))).getStatusCode());
            // Unknown jti (404).
            assertEquals(HttpStatus.NOT_FOUND, assertThrows(ResponseStatusException.class,
                    () -> controller.requeueDeadLetter("exec-tok", "missing",
                            new GatewayModels.RequeueDeadLetterRequest("ops-1", "ticket-1"))).getStatusCode());
            // SENT record cannot be requeued (409).
            assertEquals(HttpStatus.CONFLICT, assertThrows(ResponseStatusException.class,
                    () -> controller.requeueDeadLetter("exec-tok", "jti-sent-1",
                            new GatewayModels.RequeueDeadLetterRequest("ops-1", "ticket-2"))).getStatusCode());

            // Valid DEAD_LETTER requeue succeeds, preserves idempotency key, resets attempts, records operator note.
            GatewayModels.OutboxRecord requeued = controller.requeueDeadLetter("exec-tok", "jti-dlq-1",
                    new GatewayModels.RequeueDeadLetterRequest("oncall-mani", "INC-2026-42 cloud restored"));
            assertEquals("PENDING", requeued.status());
            assertEquals(0, requeued.attempts());
            assertEquals("gw-cnf-jti-dlq-1-SUCCEEDED", requeued.idempotencyKey());
            assertTrue(requeued.lastError().contains("oncall-mani"));
            assertTrue(requeued.lastError().contains("INC-2026-42"));
        }
    }

    private static void exhaustToDeadLetter(ConfirmationOutbox outbox, String jti) {
        outbox.enqueue(jti, jti, "TR-" + jti, "SUCCEEDED");
        CloudControlPlaneClient down = new CloudControlPlaneClient() {
            @Override public boolean isEnabled() { return true; }
            @Override public void consume(String t, String h, String g, String k) { }
            @Override public void confirm(String d, String r, String s, String k) {
                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Cloud unreachable");
            }
        };
        OutboxWorker worker = new OutboxWorker(outbox, down);
        Instant t = Instant.now();
        for (int i = 0; i < 10; i++) {
            worker.runOnce(10, t.plusSeconds(i * 3600L), 1);
        }
        assertEquals("DEAD_LETTER", outbox.find(jti).orElseThrow().status());
    }
}
