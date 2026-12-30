package com.trustrail.gateway;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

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

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class RazorpayXFinanceConnectorTest {

    private static final String PASSWORD = "changeit-test-2026";

    @TempDir
    Path tempDir;

    @Test
    void enforcesRazorpayXPayoutsContractBeneficiaryBindingCoSignatureAndFailSafeStatuses() throws Exception {
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        String pubB64 = Base64.getEncoder().encodeToString(pair.getPublic().getEncoded());
        String input = "TRUSTRAIL:RAZORPAYX:TEST";
        Signature s = Signature.getInstance("Ed25519");
        s.initSign(pair.getPrivate());
        s.update(input.getBytes(StandardCharsets.UTF_8));
        String validSig = Base64.getUrlEncoder().withoutPadding().encodeToString(s.sign());

        Map<String, RazorpayXFinanceConnector.BeneficiaryDestination> validMap = Map.of(
                "fp-1", new RazorpayXFinanceConnector.BeneficiaryDestination(
                        "sup-1", "fa_verified_supplier_1", "NEFT", "vendor bill", true, "ACTIVE", "2020-01-01T00:00:00Z"),
                "fp-revoked", new RazorpayXFinanceConnector.BeneficiaryDestination(
                        "sup-1", "fa_revoked_1", "NEFT", "vendor bill", true, "REVOKED", ""),
                "fp-unverified", new RazorpayXFinanceConnector.BeneficiaryDestination(
                        "sup-1", "fa_unverified_1", "NEFT", "vendor bill", false, "ACTIVE", ""),
                "fp-cooling", new RazorpayXFinanceConnector.BeneficiaryDestination(
                        "sup-1", "fa_cooling_1", "NEFT", "vendor bill", true, "ACTIVE", "2099-01-01T00:00:00Z"));

        ObjectMapper om = new ObjectMapper();
        assertThrows(IllegalStateException.class, () -> new RazorpayXFinanceConnector(
                om, pubB64, "https://api.razorpay.com", "rzp_live_danger", "secret", "src-acct-test", false, validMap, null));
        assertThrows(IllegalStateException.class, () -> new RazorpayXFinanceConnector(
                om, pubB64, "https://api.razorpay.com", "", "secret", "src-acct-test", false, validMap, null));
        assertThrows(IllegalStateException.class, () -> new RazorpayXFinanceConnector(
                om, pubB64, "https://api.razorpay.com", "rzp_test_123", "", "src-acct-test", false, validMap, null));
        assertThrows(IllegalStateException.class, () -> new RazorpayXFinanceConnector(
                om, pubB64, "https://api.razorpay.com", "rzp_test_123", "secret", "", false, validMap, null));
        assertThrows(IllegalArgumentException.class, () -> new RazorpayXFinanceConnector(
                om, pubB64, "http://api.razorpay.com", "rzp_test_123", "secret", "src-acct-test", false, validMap, null));
        // Empty map, blank supplierId, wrong fund account prefix, and invalid mode MUST fail closed at startup.
        assertThrows(IllegalStateException.class, () -> new RazorpayXFinanceConnector(
                om, pubB64, "https://api.razorpay.com", "rzp_test_123", "secret", "src-acct-test", false, Map.of(), null));
        assertThrows(IllegalStateException.class, () -> new RazorpayXFinanceConnector(
                om, pubB64, "https://api.razorpay.com", "rzp_test_123", "secret", "src-acct-test", false,
                Map.of("fp-1", new RazorpayXFinanceConnector.BeneficiaryDestination("", "fa_123", "NEFT", "payout", true, "ACTIVE", "")), null));
        assertThrows(IllegalStateException.class, () -> new RazorpayXFinanceConnector(
                om, pubB64, "https://api.razorpay.com", "rzp_test_123", "secret", "src-acct-test", false,
                Map.of("fp-1", new RazorpayXFinanceConnector.BeneficiaryDestination("sup-1", "bad_id", "NEFT", "payout", true, "ACTIVE", "")), null));
        assertThrows(IllegalStateException.class, () -> new RazorpayXFinanceConnector(
                om, pubB64, "https://api.razorpay.com", "rzp_test_123", "secret", "src-acct-test", false,
                Map.of("fp-1", new RazorpayXFinanceConnector.BeneficiaryDestination("sup-1", "fa_123", "SWIFT", "payout", true, "ACTIVE", "")), null));

        Path caKs = tempDir.resolve("ca.p12");
        Path caCert = tempDir.resolve("ca.cer");
        Path trustStore = tempDir.resolve("trust.p12");
        Path serverKs = tempDir.resolve("server.p12");
        MtlsSslContextFactoryTest.createCa(caKs, caCert, "CN=RazorpayX-Test-CA");
        MtlsSslContextFactoryTest.createTrustStore(trustStore, "ca", caCert);
        MtlsSslContextFactoryTest.createSignedCert(caKs, caCert, serverKs, "server", "CN=127.0.0.1",
                "san=ip:127.0.0.1,dns:localhost", "30", null);

        AtomicInteger postHits = new AtomicInteger();
        AtomicInteger redirectHits = new AtomicInteger();
        AtomicInteger postStatus = new AtomicInteger(200);
        AtomicReference<String> postBody = new AtomicReference<>("{\"id\":\"pout_123\",\"status\":\"processed\"}");
        AtomicReference<String> lastAuth = new AtomicReference<>();
        AtomicReference<String> lastIdem = new AtomicReference<>();
        AtomicReference<String> lastJson = new AtomicReference<>();
        AtomicReference<String> queryBody = new AtomicReference<>("{\"id\":\"pout_123\",\"status\":\"processed\"}");

        HttpsServer server = startServer(serverKs, trustStore, postHits, redirectHits,
                postStatus, postBody, lastAuth, lastIdem, lastJson, queryBody);
        try {
            SSLContext clientSsl = trustOnlyContext(trustStore);
            String baseUrl = "https://127.0.0.1:" + server.getAddress().getPort();
            RazorpayXFinanceConnector connector = new RazorpayXFinanceConnector(
                    om, pubB64, baseUrl, "rzp_test_sandbox_2026", "test_secret_2026",
                    "src-acct-sandbox", false, validMap, clientSsl);
            assertFalse(connector.isSimulated());

            String expectedBasic = "Basic " + Base64.getEncoder()
                    .encodeToString("rzp_test_sandbox_2026:test_secret_2026".getBytes(StandardCharsets.UTF_8));

            // 1. Valid co-signature + verified beneficiary sends fund_account_id, mode, purpose, queue_if_low_balance=false.
            GatewayModels.ExecutionOutcome processed = connector.executeBound(
                    "jti-1", "TR-1", new BigDecimal("123.45"), "INR", "sup-1", "fp-1", input, validSig);
            assertEquals("SUCCEEDED", processed.status());
            assertEquals("pout_123", processed.executionReference());
            assertEquals(expectedBasic, lastAuth.get());
            assertEquals("TR-1", lastIdem.get());
            JsonNode sent = om.readTree(lastJson.get());
            assertEquals("src-acct-sandbox", sent.path("account_number").asText());
            assertEquals("fa_verified_supplier_1", sent.path("fund_account_id").asText());
            assertEquals("NEFT", sent.path("mode").asText());
            assertEquals("vendor bill", sent.path("purpose").asText());
            assertFalse(sent.path("queue_if_low_balance").asBoolean(true));
            assertEquals(12345L, sent.path("amount").asLong());
            assertEquals("INR", sent.path("currency").asText());
            assertEquals("TR-1", sent.path("reference_id").asText());
            assertEquals("jti-1", sent.path("notes").path("trustrail_jti").asText());
            assertEquals("fp-1", sent.path("notes").path("beneficiary_fingerprint").asText());

            // 2. Legacy unbound execute(), null/blank/cross-supplier, unmapped, revoked, unverified, and cooling-off blocked with ZERO HTTP calls.
            assertThrows(SecurityException.class, () -> connector.execute(
                    "jti-unbound", "TR-unbound", new BigDecimal("10.00"), "INR", "fp-1", input, validSig));
            assertThrows(SecurityException.class, () -> connector.executeBound(
                    "jti-null-sup", "TR-null-sup", new BigDecimal("10.00"), "INR", null, "fp-1", input, validSig));
            assertThrows(SecurityException.class, () -> connector.executeBound(
                    "jti-blank-sup", "TR-blank-sup", new BigDecimal("10.00"), "INR", "   ", "fp-1", input, validSig));
            assertThrows(SecurityException.class, () -> connector.executeBound(
                    "jti-unmapped", "TR-unmapped", new BigDecimal("10.00"), "INR", "sup-1", "fp-unknown", input, validSig));
            assertThrows(SecurityException.class, () -> connector.executeBound(
                    "jti-cross-sup", "TR-cross-sup", new BigDecimal("10.00"), "INR", "sup-OTHER", "fp-1", input, validSig));
            assertThrows(SecurityException.class, () -> connector.executeBound(
                    "jti-revoked", "TR-revoked", new BigDecimal("10.00"), "INR", "sup-1", "fp-revoked", input, validSig));
            assertThrows(SecurityException.class, () -> connector.executeBound(
                    "jti-unverified", "TR-unverified", new BigDecimal("10.00"), "INR", "sup-1", "fp-unverified", input, validSig));
            assertThrows(SecurityException.class, () -> connector.executeBound(
                    "jti-cooling", "TR-cooling", new BigDecimal("10.00"), "INR", "sup-1", "fp-cooling", input, validSig));
            assertEquals(1, postHits.get());

            // 3. Forged co-signature blocked locally with ZERO HTTP calls.
            assertThrows(SecurityException.class, () -> connector.executeBound(
                    "jti-bad", "TR-bad", new BigDecimal("10.00"), "INR", "sup-1", "fp-1", input, "forged"));
            assertEquals(1, postHits.get());

            // 4. Sub-paise precision rejected locally with ZERO HTTP calls.
            assertEquals("FAILED", connector.executeBound(
                    "jti-sub", "TR-sub", new BigDecimal("10.123"), "INR", "sup-1", "fp-1", input, validSig).status());
            assertEquals(1, postHits.get());

            // 5. queued / pending / processing / malformed -> UNKNOWN; rejected / cancelled / reversed -> FAILED.
            for (String ambStatus : new String[] { "queued", "pending", "processing" }) {
                postBody.set("{\"id\":\"pout_a\",\"status\":\"" + ambStatus + "\"}");
                assertEquals("UNKNOWN", connector.executeBound(
                        "jti-" + ambStatus, "TR-" + ambStatus, new BigDecimal("10.00"), "INR", "sup-1", "fp-1", input, validSig).status());
            }
            postBody.set("not-json");
            assertEquals("UNKNOWN", connector.executeBound(
                    "jti-malformed", "TR-malformed", new BigDecimal("10.00"), "INR", "sup-1", "fp-1", input, validSig).status());
            for (String failStatus : new String[] { "rejected", "cancelled", "reversed" }) {
                postBody.set("{\"id\":\"pout_f\",\"status\":\"" + failStatus + "\"}");
                assertEquals("FAILED", connector.executeBound(
                        "jti-" + failStatus, "TR-" + failStatus, new BigDecimal("10.00"), "INR", "sup-1", "fp-1", input, validSig).status());
            }

            // 6. 400/401/403/422 -> FAILED; 409 / 429 / 500 / 302 -> UNKNOWN (no redirect followed).
            for (int rej : new int[] { 400, 401, 403, 422 }) {
                postStatus.set(rej);
                assertEquals("FAILED", connector.executeBound(
                        "jti-" + rej, "TR-" + rej, new BigDecimal("10.00"), "INR", "sup-1", "fp-1", input, validSig).status());
            }
            for (int amb : new int[] { 409, 429, 500, 302 }) {
                postStatus.set(amb);
                assertEquals("UNKNOWN", connector.executeBound(
                        "jti-" + amb, "TR-" + amb, new BigDecimal("10.00"), "INR", "sup-1", "fp-1", input, validSig).status());
            }
            assertEquals(0, redirectHits.get());

            // 7. queryStatus mapping (direct provider ID and N-04 local TR-... reference_id lookup).
            queryBody.set("{\"id\":\"pout_123\",\"status\":\"processed\"}");
            assertEquals("SUCCEEDED", connector.queryStatus("pout_123"));
            queryBody.set("{\"id\":\"pout_123\",\"status\":\"reversed\"}");
            assertEquals("FAILED", connector.queryStatus("pout_123"));
            queryBody.set("{\"id\":\"pout_123\",\"status\":\"processing\"}");
            assertEquals("UNKNOWN", connector.queryStatus("pout_123"));
            queryBody.set("{\"items\":[{\"id\":\"pout_999\",\"reference_id\":\"TR-timeout-rzp\",\"status\":\"processed\"}]}");
            assertEquals("SUCCEEDED", connector.queryStatus("TR-timeout-rzp"));
            assertEquals("UNKNOWN", connector.queryStatus("TR-missing-rzp"));
        } finally {
            server.stop(0);
        }
    }

    private static HttpsServer startServer(
            Path serverKs, Path trustStore, AtomicInteger postHits, AtomicInteger redirectHits,
            AtomicInteger postStatus, AtomicReference<String> postBody,
            AtomicReference<String> lastAuth, AtomicReference<String> lastIdem,
            AtomicReference<String> lastJson, AtomicReference<String> queryBody) throws Exception {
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
            lastIdem.set(exchange.getRequestHeaders().getFirst("X-Payout-Idempotency"));
            lastJson.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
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
