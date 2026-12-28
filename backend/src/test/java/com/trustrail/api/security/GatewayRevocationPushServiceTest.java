package com.trustrail.api.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

class GatewayRevocationPushServiceTest {

    @Test
    void sendsGatewayIdAndDedicatedRevocationAuthHeader() throws Exception {
        AtomicReference<String> revHeader = new AtomicReference<>();
        AtomicReference<String> gwAuthHeader = new AtomicReference<>();
        AtomicReference<String> body = new AtomicReference<>();

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int port = server.getAddress().getPort();
        server.createContext("/gateway/v1/revocations", exchange -> {
            revHeader.set(exchange.getRequestHeaders().getFirst("X-Revocation-Auth"));
            gwAuthHeader.set(exchange.getRequestHeaders().getFirst("X-Gateway-Auth"));
            body.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        server.start();
        try {
            GatewayRevocationPushService service = new GatewayRevocationPushService(
                    null, new ObjectMapper(), "rev-only-token-2026");
            boolean ok = service.deliver("http://127.0.0.1:" + port, "gw-prod-1", "tenant-1", 4, "mnd-1", 2);
            assertTrue(ok);
            assertEquals("rev-only-token-2026", revHeader.get());
            assertNull(gwAuthHeader.get());
            assertTrue(body.get().contains("\"gatewayId\":\"gw-prod-1\""));
            assertTrue(body.get().contains("\"tenantId\":\"tenant-1\""));
        } finally {
            server.stop(0);
        }
    }
}
