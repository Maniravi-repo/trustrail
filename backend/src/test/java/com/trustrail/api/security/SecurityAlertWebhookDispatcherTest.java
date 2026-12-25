package com.trustrail.api.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

class SecurityAlertWebhookDispatcherTest {

    @Test
    void disabledByDefaultAndRejectsUnsafeSchemes() {
        SecurityAlertWebhookDispatcher disabled = new SecurityAlertWebhookDispatcher(null, null, "", "");
        assertFalse(disabled.isEnabled());

        assertThrows(IllegalArgumentException.class,
                () -> new SecurityAlertWebhookDispatcher(null, null, "file:///etc/passwd", ""));
    }

    @Test
    void deliversHmacSignedPayloadAndHandlesServerErrors() throws Exception {
        String secret = "test-webhook-secret-2026";
        String payload = "{\"incidentId\":\"inc-1\",\"severity\":\"CRITICAL\"}";
        AtomicReference<String> receivedSig = new AtomicReference<>();
        AtomicReference<String> receivedBody = new AtomicReference<>();

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int port = server.getAddress().getPort();
        server.createContext("/ok", exchange -> {
            receivedSig.set(exchange.getRequestHeaders().getFirst("X-TrustRail-Signature"));
            receivedBody.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            exchange.sendResponseHeaders(204, -1);
            exchange.close();
        });
        server.createContext("/fail", exchange -> {
            exchange.sendResponseHeaders(500, -1);
            exchange.close();
        });
        server.start();
        try {
            SecurityAlertWebhookDispatcher okDispatcher = new SecurityAlertWebhookDispatcher(
                    null, null, "http://127.0.0.1:" + port + "/ok", secret);
            assertTrue(okDispatcher.isEnabled());
            assertTrue(okDispatcher.deliver(UUID.randomUUID(), UUID.randomUUID(), payload));
            assertEquals(payload, receivedBody.get());
            assertEquals("sha256=" + SecurityAlertWebhookDispatcher.hmacSha256Hex(secret, payload), receivedSig.get());

            SecurityAlertWebhookDispatcher failDispatcher = new SecurityAlertWebhookDispatcher(
                    null, null, "http://127.0.0.1:" + port + "/fail", secret);
            assertFalse(failDispatcher.deliver(UUID.randomUUID(), UUID.randomUUID(), payload));
        } finally {
            server.stop(0);
        }
    }
}
