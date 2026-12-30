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
import java.util.Map;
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
    void enforcesStripeConnectTransferAndPayoutDestinationBindingAndFailSafeStatuses() throws Exception {
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        String pubB64 = Base64.getEncoder().encodeToString(pair.getPublic().getEncoded());
        String input = "TRUSTRAIL:STRIPE:TEST";
        Signature s = Signature.getInstance("Ed25519");
        s.initSign(pair.getPrivate());
        s.update(input.getBytes(StandardCharsets.UTF_8));
        String validSig = Base64.getUrlEncoder().withoutPadding().encodeToString(s.sign());

        Map<String, StripeFinanceConnector.BeneficiaryDestination> connectMap = Map.of(
                "fp-1", new StripeFinanceConnector.BeneficiaryDestination(
                        "sup-1", "acct_supplier_001", true, "ACTIVE", "2020-01-01T00:00:00Z"),
                "fp-revoked", new StripeFinanceConnector.BeneficiaryDestination(
                        "sup-1", "acct_revoked_001", true, "REVOKED", ""),
                "fp-unverified", new StripeFinanceConnector.BeneficiaryDestination(
                        "sup-1", "acct_unverified_001", false, "ACTIVE", ""),
                "fp-cooling", new StripeFinanceConnector.BeneficiaryDestination(
                        "sup-1", "acct_cooling_001", true, "ACTIVE", "2099-01-01T00:00:00Z"));
        Map<String, StripeFinanceConnector.BeneficiaryDestination> payoutMap = Map.of(
                "fp-bank", new StripeFinanceConnector.BeneficiaryDestination(
                        "sup-bank", "ba_verified_001", true, "ACTIVE", "2020-01-01T00:00:00Z"));

        ObjectMapper om = new ObjectMapper();
        assertThrows(IllegalStateException.class, () -> new StripeFinanceConnector(
                om, pubB64, "https://api.stripe.com", "sk_live_danger", false,
                StripeFinanceConnector.Rail.CONNECT_TRANSFER, connectMap, null));
        assertThrows(IllegalStateException.class, () -> new StripeFinanceConnector(
                om, pubB64, "https://api.stripe.com", "", false,
                StripeFinanceConnector.Rail.CONNECT_TRANSFER, connectMap, null));
        assertThrows(IllegalArgumentException.class, () -> new StripeFinanceConnector(
                om, pubB64, "http://api.stripe.com", "sk_test_123", false,
                StripeFinanceConnector.Rail.CONNECT_TRANSFER, connectMap, null));
        // Wrong destination prefix or blank supplierId MUST fail closed at startup.
        assertThrows(IllegalStateException.class, () -> new StripeFinanceConnector(
                om, pubB64, "https://api.stripe.com", "sk_test_123", false,
                StripeFinanceConnector.Rail.CONNECT_TRANSFER,
                Map.of("fp-1", new StripeFinanceConnector.BeneficiaryDestination("", "acct_123", true, "ACTIVE", "")), null));
        assertThrows(IllegalStateException.class, () -> new StripeFinanceConnector(
                om, pubB64, "https://api.stripe.com", "sk_test_123", false,
                StripeFinanceConnector.Rail.CONNECT_TRANSFER, payoutMap, null));
        assertThrows(IllegalStateException.class, () -> new StripeFinanceConnector(
                om, pubB64, "https://api.stripe.com", "sk_test_123", false,
                StripeFinanceConnector.Rail.PAYOUT, connectMap, null));
        assertThrows(IllegalStateException.class, () -> StripeFinanceConnector.Rail.parse("wire"));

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
        AtomicReference<String> lastPath = new AtomicReference<>();
        AtomicReference<String> postBody = new AtomicReference<>("{\"id\":\"tr_123\",\"reversed\":false}");
        AtomicReference<String> lastAuth = new AtomicReference<>();
        AtomicReference<String> lastIdem = new AtomicReference<>();
        AtomicReference<String> lastForm = new AtomicReference<>();
        AtomicReference<String> queryBody = new AtomicReference<>("{\"id\":\"tr_123\",\"reversed\":false}");

        HttpsServer server = startServer(serverKs, trustStore, postHits, redirectHits,
                postStatus, lastPath, postBody, lastAuth, lastIdem, lastForm, queryBody);
        try {
            SSLContext clientSsl = trustOnlyContext(trustStore);
            String baseUrl = "https://127.0.0.1:" + server.getAddress().getPort();

            // --- Part A: CONNECT_TRANSFER (third-party vendor payout) ---
            StripeFinanceConnector transfer = new StripeFinanceConnector(
                    om, pubB64, baseUrl, "sk_test_sandbox_2026", false,
                    StripeFinanceConnector.Rail.CONNECT_TRANSFER, connectMap, clientSsl);
            assertFalse(transfer.isSimulated());

            GatewayModels.ExecutionOutcome transferred = transfer.executeBound(
                    "jti-1", "TR-1", new BigDecimal("123.45"), "USD", "sup-1", "fp-1", input, validSig);
            assertEquals("SUCCEEDED", transferred.status());
            assertEquals("tr_123", transferred.executionReference());
            assertEquals("/v1/transfers", lastPath.get());
            assertEquals("Bearer sk_test_sandbox_2026", lastAuth.get());
            assertEquals("TR-1", lastIdem.get());
            assertTrue(lastForm.get().contains("amount=12345"));
            assertTrue(lastForm.get().contains("currency=usd"));
            assertTrue(lastForm.get().contains("destination=acct_supplier_001"));
            assertTrue(lastForm.get().contains("transfer_group=TR-1"));
            assertTrue(lastForm.get().contains("metadata[trustrail_jti]=jti-1"));

            // Legacy unbound execute(), null/blank/cross-supplier, unmapped, revoked, unverified, and cooling-off blocked with ZERO HTTP calls.
            assertThrows(SecurityException.class, () -> transfer.execute(
                    "jti-unbound", "TR-unbound", new BigDecimal("10.00"), "USD", "fp-1", input, validSig));
            assertThrows(SecurityException.class, () -> transfer.executeBound(
                    "jti-null-sup", "TR-null-sup", new BigDecimal("10.00"), "USD", null, "fp-1", input, validSig));
            assertThrows(SecurityException.class, () -> transfer.executeBound(
                    "jti-blank-sup", "TR-blank-sup", new BigDecimal("10.00"), "USD", "  ", "fp-1", input, validSig));
            assertThrows(SecurityException.class, () -> transfer.executeBound(
                    "jti-u", "TR-u", new BigDecimal("10.00"), "USD", "sup-1", "fp-unknown", input, validSig));
            assertThrows(SecurityException.class, () -> transfer.executeBound(
                    "jti-sup", "TR-sup", new BigDecimal("10.00"), "USD", "sup-OTHER", "fp-1", input, validSig));
            assertThrows(SecurityException.class, () -> transfer.executeBound(
                    "jti-rev", "TR-rev", new BigDecimal("10.00"), "USD", "sup-1", "fp-revoked", input, validSig));
            assertThrows(SecurityException.class, () -> transfer.executeBound(
                    "jti-unv", "TR-unv", new BigDecimal("10.00"), "USD", "sup-1", "fp-unverified", input, validSig));
            assertThrows(SecurityException.class, () -> transfer.executeBound(
                    "jti-cool", "TR-cool", new BigDecimal("10.00"), "USD", "sup-1", "fp-cooling", input, validSig));
            assertEquals(1, postHits.get());

            // Forged co-signature blocked with ZERO HTTP calls.
            assertThrows(SecurityException.class, () -> transfer.executeBound(
                    "jti-bad", "TR-bad", new BigDecimal("10.00"), "USD", "sup-1", "fp-1", input, "forged"));
            assertEquals(1, postHits.get());

            // Reversed transfer -> FAILED; malformed -> UNKNOWN.
            postBody.set("{\"id\":\"tr_rev\",\"reversed\":true}");
            assertEquals("FAILED", transfer.executeBound(
                    "jti-rev", "TR-rev", new BigDecimal("10.00"), "USD", "sup-1", "fp-1", input, validSig).status());
            postBody.set("{\"id\":\"po_wrong_prefix\"}");
            assertEquals("UNKNOWN", transfer.executeBound(
                    "jti-badid", "TR-badid", new BigDecimal("10.00"), "USD", "sup-1", "fp-1", input, validSig).status());

            // --- Part B: PAYOUT (explicit verified external bank account ba_...) ---
            StripeFinanceConnector payout = new StripeFinanceConnector(
                    om, pubB64, baseUrl, "sk_test_sandbox_2026", false,
                    StripeFinanceConnector.Rail.PAYOUT, payoutMap, clientSsl);
            postBody.set("{\"id\":\"po_123\",\"status\":\"paid\"}");
            GatewayModels.ExecutionOutcome paid = payout.executeBound(
                    "jti-po", "TR-po", new BigDecimal("50.00"), "USD", "sup-bank", "fp-bank", input, validSig);
            assertEquals("SUCCEEDED", paid.status());
            assertEquals("/v1/payouts", lastPath.get());
            assertTrue(lastForm.get().contains("destination=ba_verified_001"));

            postBody.set("{\"id\":\"po_p\",\"status\":\"pending\"}");
            assertEquals("UNKNOWN", payout.executeBound(
                    "jti-p", "TR-p", new BigDecimal("10.00"), "USD", "sup-bank", "fp-bank", input, validSig).status());
            postBody.set("{\"id\":\"po_t\",\"status\":\"in_transit\"}");
            assertEquals("UNKNOWN", payout.executeBound(
                    "jti-t", "TR-t", new BigDecimal("10.00"), "USD", "sup-bank", "fp-bank", input, validSig).status());
            postBody.set("{\"id\":\"po_f\",\"status\":\"failed\"}");
            assertEquals("FAILED", payout.executeBound(
                    "jti-f", "TR-f", new BigDecimal("10.00"), "USD", "sup-bank", "fp-bank", input, validSig).status());

            // Sub-cent precision rejected locally.
            int hitsBefore = postHits.get();
            assertEquals("FAILED", payout.executeBound(
                    "jti-sub", "TR-sub", new BigDecimal("10.123"), "USD", "sup-bank", "fp-bank", input, validSig).status());
            assertEquals(hitsBefore, postHits.get());

            // 422 -> FAILED; 409 / 429 / 500 / 302 -> UNKNOWN (no redirect followed).
            postStatus.set(422);
            assertEquals("FAILED", payout.executeBound(
                    "jti-422", "TR-422", new BigDecimal("10.00"), "USD", "sup-bank", "fp-bank", input, validSig).status());
            for (int amb : new int[] { 409, 429, 500, 302 }) {
                postStatus.set(amb);
                assertEquals("UNKNOWN", payout.executeBound(
                        "jti-" + amb, "TR-" + amb, new BigDecimal("10.00"), "USD", "sup-bank", "fp-bank", input, validSig).status());
            }
            assertEquals(0, redirectHits.get());

            // queryStatus on both rails (direct provider ID and N-04 local TR-... idempotency lookup).
            queryBody.set("{\"id\":\"po_123\",\"status\":\"canceled\"}");
            assertEquals("FAILED", payout.queryStatus("po_123"));
            queryBody.set("{\"data\":[{\"id\":\"po_999\",\"status\":\"paid\",\"metadata\":{\"idempotency_ref\":\"TR-timeout-po\"}}]}");
            assertEquals("SUCCEEDED", payout.queryStatus("TR-timeout-po"));
            queryBody.set("{\"id\":\"tr_123\",\"reversed\":false}");
            assertEquals("SUCCEEDED", transfer.queryStatus("tr_123"));
            queryBody.set("{\"id\":\"tr_123\",\"reversed\":true}");
            assertEquals("FAILED", transfer.queryStatus("tr_123"));
            queryBody.set("{\"data\":[{\"id\":\"tr_999\",\"reversed\":false,\"transfer_group\":\"TR-timeout-tr\"}]}");
            assertEquals("SUCCEEDED", transfer.queryStatus("TR-timeout-tr"));
            assertEquals("UNKNOWN", transfer.queryStatus("TR-missing-tr"));
        } finally {
            server.stop(0);
        }
    }

    private static HttpsServer startServer(
            Path serverKs, Path trustStore, AtomicInteger postHits, AtomicInteger redirectHits,
            AtomicInteger postStatus, AtomicReference<String> lastPath, AtomicReference<String> postBody,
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
        for (String ctx : new String[] { "/v1/payouts", "/v1/transfers" }) {
            server.createContext(ctx, exchange -> {
                if ("GET".equals(exchange.getRequestMethod())) {
                    byte[] out = queryBody.get().getBytes(StandardCharsets.UTF_8);
                    exchange.getResponseHeaders().add("Content-Type", "application/json");
                    exchange.sendResponseHeaders(200, out.length);
                    exchange.getResponseBody().write(out);
                    exchange.close();
                    return;
                }
                postHits.incrementAndGet();
                lastPath.set(exchange.getRequestURI().getPath());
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
        }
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
