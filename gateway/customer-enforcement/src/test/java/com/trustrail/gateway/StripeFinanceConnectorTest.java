package com.trustrail.gateway;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.Signature;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class StripeFinanceConnectorTest {

    private static final String PASSWORD = "changeit-test-2026";

    @TempDir
    Path tempDir;

    @Test
    void enforcesStripePayoutsContractCoSignatureIdempotencyAndFailSafeStatuses() throws Exception {
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        String pubB64 = Base64.getEncoder().encodeToString(pair.getPublic().getEncoded());
        String input = "TRUSTRAIL:STRIPE:TEST";
        Signature s = Signature.getInstance("Ed25519");
        s.initSign(pair.getPrivate());
        s.update(input.getBytes(StandardCharsets.UTF_8));
        String validSig = Base64.getUrlEncoder().withoutPadding().encodeToString(s.sign());

        ObjectMapper om = new ObjectMapper();
        assertThrows(IllegalStateException.class, () -> new StripeFinanceConnector(
                om, pubB64, "https://api.stripe.com", "sk_live_danger", false, null));
        assertThrows(IllegalStateException.class, () -> new StripeFinanceConnector(
                om, pubB64, "https://api.stripe.com", "", false, null));
        assertThrows(IllegalArgumentException.class, () -> new StripeFinanceConnector(
                om, pubB64, "http://api.stripe.com", "sk_test_123", false, null));

        Path caKs = tempDir.resolve("ca.p12");
        Path caCert = tempDir.resolve("ca.cer");
        Path trustStore = tempDir.resolve("trust.p12");
        Path serverKs = tempDir.resolve("server.p12");
        MtlsSslContextFactoryTest.createCa(caKs, caCert, "CN=Stripe-Test-CA");
        MtlsSslContextFactoryTest.createTrustStore(trustStore, "ca", caCert);
        MtlsSslContextFactoryTest.createSignedCert(caKs, caCert, serverKs, "server", "CN=127.0.0.1",
                "san=ip:127.0.0.1,dns:localhost", "30", null);

        AtomicInteger postHits = new AtomicInteger();
        AtomicInteger redirectHits = new AtomicInteger();
        AtomicInteger postStatus = new AtomicInteger(200);
        AtomicReference<String> postBody = new AtomicReference<>("{\"id\":\"po_123\",\"status\":\"paid\"}");
        AtomicReference<String> lastAuth = new AtomicReference<>();
        AtomicReference<String> lastIdem = new AtomicReference<>();
        AtomicReference<String> lastForm = new AtomicReference<>();
        AtomicReference<String> queryBody = new AtomicReference<>("{\"id\":\"po_123\",\"status\":\"paid\"}");

        HttpsServer server = startServer(serverKs, trustStore, postHits, redirectHits,
                postStatus, postBody, lastAuth, lastIdem, lastForm, queryBody);
        try {
            SSLContext clientSsl = trustOnlyContext(trustStore);
            String baseUrl = "https://127.0.0.1:" + server.getAddress().getPort();
            StripeFinanceConnector connector = new StripeFinanceConnector(
                    om, pubB64, baseUrl, "sk_test_sandbox_2026", false, clientSsl);
            assertFalse(connector.isSimulated());

            // 1. Valid co-signature sends exact minor units, bearer token, and Idempotency-Key.
            GatewayModels.ExecutionOutcome paid = connector.execute(
                    "jti-1", "TR-1", new BigDecimal("123.45"), "USD", "fp-1", input, validSig);
            assertEquals("SUCCEEDED", paid.status());
            assertEquals("po_123", paid.executionReference());
            assertEquals("Bearer sk_test_sandbox_2026", lastAuth.get());
            assertEquals("TR-1", lastIdem.get());
            assertTrue(lastForm.get().contains("amount=12345"));
            assertTrue(lastForm.get().contains("currency=usd"));
            assertTrue(lastForm.get().contains("metadata[trustrail_jti]=jti-1"));

            // 2. Forged co-signature blocked locally with ZERO HTTP calls.
            assertThrows(SecurityException.class, () -> connector.execute(
                    "jti-bad", "TR-bad", new BigDecimal("10.00"), "USD", "fp-1", input, "forged"));
            assertEquals(1, postHits.get());

            // 3. Sub-cent precision rejected locally with ZERO HTTP calls.
            assertEquals("FAILED", connector.execute(
                    "jti-sub", "TR-sub", new BigDecimal("10.123"), "USD", "fp-1", input, validSig).status());
            assertEquals(1, postHits.get());

            // 4. pending / in_transit -> UNKNOWN; failed / canceled -> FAILED.
            postBody.set("{\"id\":\"po_p\",\"status\":\"pending\"}");
            assertEquals("UNKNOWN", connector.execute(
                    "jti-p", "TR-p", new BigDecimal("10.00"), "USD", "fp-1", input, validSig).status());
            postBody.set("{\"id\":\"po_t\",\"status\":\"in_transit\"}");
            assertEquals("UNKNOWN", connector.execute(
                    "jti-t", "TR-t", new BigDecimal("10.00"), "USD", "fp-1", input, validSig).status());
            postBody.set("{\"id\":\"po_f\",\"status\":\"failed\"}");
            assertEquals("FAILED", connector.execute(
                    "jti-f", "TR-f", new BigDecimal("10.00"), "USD", "fp-1", input, validSig).status());

            // 5. 422 -> FAILED; 409 / 429 / 500 / 302 -> UNKNOWN (no redirect followed).
            postStatus.set(422);
            assertEquals("FAILED", connector.execute(
                    "jti-422", "TR-422", new BigDecimal("10.00"), "USD", "fp-1", input, validSig).status());
            for (int amb : new int[] { 409, 429, 500, 302 }) {
                postStatus.set(amb);
                assertEquals("UNKNOWN", connector.execute(
                        "jti-" + amb, "TR-" + amb, new BigDecimal("10.00"), "USD", "fp-1", input, validSig).status());
            }
            assertEquals(0, redirectHits.get());

            // 6. queryStatus mapping.
            queryBody.set("{\"id\":\"po_123\",\"status\":\"paid\"}");
            assertEquals("SUCCEEDED", connector.queryStatus("po_123"));
            queryBody.set("{\"id\":\"po_123\",\"status\":\"canceled\"}");
            assertEquals("FAILED", connector.queryStatus("po_123"));
            queryBody.set("{\"id\":\"po_123\",\"status\":\"in_transit\"}");
            assertEquals("UNKNOWN", connector.queryStatus("po_123"));
        } finally {
            server.stop(0);
        }
    }

    private static HttpsServer startServer(
            Path serverKs, Path trustStore, AtomicInteger postHits, AtomicInteger redirectHits,
            AtomicInteger postStatus, AtomicReference<String> postBody,
            AtomicReference<String> lastAuth, AtomicReference<String> lastIdem,
            AtomicReference<String> lastForm, AtomicReference<String> queryBody) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(serverKs)) { ks.load(in, PASSWORD.toCharArray()); }
        KeyStore ts = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(trustStore)) { ts.load(in, PASSWORD.toCharArray()); }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, PASSWORD.toCharArray());
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ts);
        SSLContext ssl = SSLContext.getInstance("TLSv1.3");
        ssl.init(kmf.getKeyManagers(), tmf.getTrustManagers(), new SecureRandom());

        HttpsServer server = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int port = server.getAddress().getPort();
        server.setHttpsConfigurator(new HttpsConfigurator(ssl));
        server.createContext("/v1/payouts", exchange -> {
            if ("GET".equals(exchange.getRequestMethod())) {
                byte[] out = queryBody.get().getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, out.length);
                exchange.getResponseBody().write(out);
                exchange.close();
                return;
            }
            postHits.incrementAndGet();
            lastAuth.set(exchange.getRequestHeaders().getFirst("Authorization"));
            lastIdem.set(exchange.getRequestHeaders().getFirst("Idempotency-Key"));
            lastForm.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            int code = postStatus.get();
            if (code == 302) {
                exchange.getResponseHeaders().add("Location", "https://127.0.0.1:" + port + "/steal");
                exchange.sendResponseHeaders(302, -1);
                exchange.close();
                return;
            }
            byte[] out = postBody.get().getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(code, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.createContext("/steal", exchange -> {
            redirectHits.incrementAndGet();
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        server.start();
        return server;
    }

    private static SSLContext trustOnlyContext(Path trustStore) throws Exception {
        KeyStore ts = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(trustStore)) { ts.load(in, PASSWORD.toCharArray()); }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ts);
        SSLContext ssl = SSLContext.getInstance("TLSv1.3");
        ssl.init(null, tmf.getTrustManagers(), new SecureRandom());
        return ssl;
    }
}
