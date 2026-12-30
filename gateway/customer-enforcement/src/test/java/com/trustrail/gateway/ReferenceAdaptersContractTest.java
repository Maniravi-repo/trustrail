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
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManagerFactory;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.support.PropertySourcesPlaceholderConfigurer;
import org.springframework.core.env.MapPropertySource;

/**
 * End-to-end live TLSv1.3 mTLS contract suite for {@link HttpFinanceConnector}
 * and {@link HttpKmsGatewaySigner}.
 */
class ReferenceAdaptersContractTest {

    private static final String PASSWORD = "changeit-test-2026";

    @TempDir
    Path tempDir;

    @Configuration
    static class SupportConfig {
        @Bean
        static PropertySourcesPlaceholderConfigurer propertyConfigurer() {
            return new PropertySourcesPlaceholderConfigurer();
        }

        @Bean
        ObjectMapper objectMapper() {
            return new ObjectMapper();
        }

        @Bean
        ConfirmationOutbox confirmationOutbox() {
            return new InMemoryConfirmationOutbox();
        }

        @Bean
        CloudControlPlaneClient cloudControlPlaneClient() {
            return new CloudControlPlaneClient() {
                @Override public boolean isEnabled() { return true; }
                @Override public void consume(String t, String h, String g, String k) { }
                @Override public void confirm(String d, String r, String s, String k) { }
            };
        }

        @Bean
        OutboxWorker outboxWorker(ConfirmationOutbox outbox, CloudControlPlaneClient cloud) {
            return new OutboxWorker(outbox, cloud);
        }
    }

    @Test
    void verifiesHttpFinanceConnectorHttpKmsSignerProductionBootAndDualRootFlow() throws Exception {
        ObjectMapper om = new ObjectMapper();
        Path caKs = tempDir.resolve("ca.p12");
        Path caCert = tempDir.resolve("ca.cer");
        Path trustStore = tempDir.resolve("trust.p12");
        Path serverKs = tempDir.resolve("server.p12");
        Path clientKs = tempDir.resolve("client.p12");

        MtlsSslContextFactoryTest.createCa(caKs, caCert, "CN=TrustRail-Adapters-CA");
        MtlsSslContextFactoryTest.createTrustStore(trustStore, "ca", caCert);
        MtlsSslContextFactoryTest.createSignedCert(caKs, caCert, serverKs, "server", "CN=127.0.0.1",
                "san=ip:127.0.0.1,dns:localhost", "30", null);
        MtlsSslContextFactoryTest.createSignedCert(caKs, caCert, clientKs, "client", "CN=gw-adapters",
                null, "30", null);

        KeyPair kmsPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        KeyPair wrongPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        String kmsPubB64 = Base64.getEncoder().encodeToString(kmsPair.getPublic().getEncoded());
        String wrongPubB64 = Base64.getEncoder().encodeToString(wrongPair.getPublic().getEncoded());

        AtomicBoolean tamperKms = new AtomicBoolean(false);
        AtomicInteger kmsStatus = new AtomicInteger(200);
        AtomicInteger kmsRedirectHits = new AtomicInteger();

        AtomicInteger bankHits = new AtomicInteger();
        AtomicInteger bankStatus = new AtomicInteger(200);
        AtomicReference<String> bankResponseBody = new AtomicReference<>("{\"status\":\"SUCCEEDED\",\"executionReference\":\"BNK-1\"}");
        AtomicReference<String> lastIdemKey = new AtomicReference<>();
        AtomicReference<String> lastCoSig = new AtomicReference<>();
        AtomicReference<String> queryResponseStatus = new AtomicReference<>("SUCCEEDED");
        AtomicInteger queryHttpStatus = new AtomicInteger(200);
        AtomicInteger bankRedirectHits = new AtomicInteger();

        HttpsServer server = startServer(serverKs, trustStore, om, kmsPair, tamperKms, kmsStatus, kmsRedirectHits,
                bankHits, bankStatus, bankResponseBody, lastIdemKey, lastCoSig, queryResponseStatus, queryHttpStatus, bankRedirectHits);
        try {
            int port = server.getAddress().getPort();
            String bankUrl = "https://127.0.0.1:" + port + "/bank";
            String kmsSignUrl = "https://127.0.0.1:" + port + "/kms/sign";

            // 1. Full production Spring context boots with HttpFinanceConnector + HttpKmsGatewaySigner over mTLS.
            Map<String, Object> props = new HashMap<>();
            props.put("trustrail.gateway.production-mode", "true");
            props.put("trustrail.gateway.ledger-mode", "postgres");
            props.put("trustrail.gateway.allow-ephemeral-file-ledger", "false");
            props.put("trustrail.gateway.allow-ephemeral-signing-key", "false");
            props.put("trustrail.gateway.require-cloud-sync", "true");
            props.put("trustrail.gateway.cloud-base-url", "https://cloud.trustrail.example");
            props.put("trustrail.gateway.cloud-oauth-token-url", "https://auth.trustrail.example/token");
            props.put("trustrail.gateway.cloud-oauth-client-id", "gw-prod-client");
            props.put("trustrail.gateway.cloud-oauth-client-secret", "gw-prod-secret");
            props.put("trustrail.gateway.cloud-public-key-x509-base64", "cloud-pub");
            props.put("trustrail.gateway.expected-issuer", "trustrail-prod");
            props.put("trustrail.gateway.expected-tenant-id", "tenant-prod");
            props.put("trustrail.gateway.auth-token", "exec-secret");
            props.put("trustrail.gateway.revocation-auth-token", "rev-secret");
            props.put("trustrail.gateway.max-revocation-staleness-seconds", "30");
            props.put("server.ssl.enabled", "true");
            props.put("server.ssl.client-auth", "need");
            props.put("trustrail.gateway.outbox.scheduler-enabled", "true");
            props.put("trustrail.gateway.mtls.enabled", "true");
            props.put("trustrail.gateway.mtls.key-store-path", clientKs.toString());
            props.put("trustrail.gateway.mtls.key-store-password", PASSWORD);
            props.put("trustrail.gateway.mtls.trust-store-path", trustStore.toString());
            props.put("trustrail.gateway.mtls.trust-store-password", PASSWORD);
            props.put("trustrail.gateway.finance-connector.mode", "http");
            props.put("trustrail.gateway.finance-connector.http.base-url", bankUrl);
            props.put("trustrail.gateway.finance-connector.http.bearer-token", "bank-tok");
            props.put("trustrail.gateway.signing.provider", "kms-http");
            props.put("trustrail.gateway.signing.require-hardware-backed", "true");
            props.put("trustrail.gateway.signing.kms-http.sign-url", kmsSignUrl);
            props.put("trustrail.gateway.signing.kms-http.bearer-token", "kms-tok");
            props.put("trustrail.gateway.signing.kms-http.key-id", "kms-prod-ed25519-1");
            props.put("trustrail.gateway.signing.kms-http.public-key-x509-base64", kmsPubB64);

            try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext()) {
                ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", props));
                ctx.register(SupportConfig.class, MtlsSslContextFactory.class,
                        DeadLetterAlertDispatcher.class, HttpKmsGatewaySigner.class,
                        HttpFinanceConnector.class, GatewayProductionConfigValidator.class,
                        OutboxScheduler.class);
                ctx.refresh();

                HttpKmsGatewaySigner kmsSigner = ctx.getBean(HttpKmsGatewaySigner.class);
                HttpFinanceConnector connector = ctx.getBean(HttpFinanceConnector.class);
                assertTrue(kmsSigner.isHardwareBacked());
                assertFalse(kmsSigner.isEphemeral());
                assertFalse(connector.isSimulated());

                // 2. End-to-end DualRootEnforcer using remote KMS co-signer + HttpFinanceConnector.
                KeyPair cloudPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
                String cloudPub = Base64.getEncoder().encodeToString(cloudPair.getPublic().getEncoded());
                InMemoryConfirmationOutbox outbox = new InMemoryConfirmationOutbox();
                CloudControlPlaneClient noopCloud = new CloudControlPlaneClient() {
                    @Override public boolean isEnabled() { return true; }
                    @Override public void consume(String t, String h, String g, String k) { }
                    @Override public void confirm(String d, String r, String s, String k) { }
                };
                try (DurableExecutionLedger ledger = new DurableExecutionLedger(
                        tempDir.resolve("adapter-ledger.json").toString(), true, outbox)) {
                    DualRootEnforcer enforcer = new DualRootEnforcer(
                            kmsSigner, ledger, connector, noopCloud, outbox, new OutboxWorker(outbox, noopCloud),
                            om, "gw-prod-1", "trustrail-prod", "tenant-prod", "cloud-k1", cloudPub,
                            new BigDecimal("5000.00"),
                            new BigDecimal("10000.00"), new BigDecimal("10000.00"), new BigDecimal("10000.00"),
                            "USD", 300, 30, true);
                    enforcer.applyRevocation(new GatewayModels.RevocationUpdateRequest("gw-prod-1", "tenant-prod", "", 1, 0));
                    long past = Instant.now().getEpochSecond() - 60;
                    ledger.recordBeneficiaryState("tenant-prod",
                            new GatewayModels.BeneficiaryState("sup-1", "acct-1", "fp-bank-1", 1, "ACTIVE", past, past));

                    Map<String, Object> action = new LinkedHashMap<>();
                    action.put("type", "INVOICE_PAYMENT");
                    action.put("supplierId", "sup-1");
                    action.put("bankAccountId", "acct-1");
                    action.put("beneficiaryFingerprint", "fp-bank-1");
                    action.put("beneficiaryAccountVersion", 1);
                    action.put("invoiceReference", "INV-ADAPT-1");
                    action.put("normalizedInvoiceReference", "inv-adapt-1");
                    action.put("amount", "250.00");
                    action.put("currency", "USD");
                    action.put("rail", "BANK_TRANSFER");
                    action.put("feeBearer", "SHA");
                    Map<String, Object> env = new LinkedHashMap<>();
                    env.put("schemaVersion", "1");
                    env.put("tenantId", "tenant-prod");
                    env.put("entityId", "entity-1");
                    env.put("agentId", "agent-1");
                    env.put("mandateId", "mnd-1");
                    env.put("mandateVersion", 1);
                    env.put("policyVersion", 1);
                    env.put("integrationId", "gw-prod-1");
                    env.put("action", action);
                    env.put("context", Map.of());

                    String jti = UUID.randomUUID().toString();
                    String txHash = CanonicalJson.hashPaymentEnvelope(om, env);
                    String token = signToken(om, cloudPair, "cloud-k1", "trustrail-prod", "gw-prod-1",
                            "tenant-prod", "mnd-1", jti, txHash);

                    GatewayModels.LedgerEntry entry = enforcer.verifyAndExecute(
                            new GatewayModels.ExecutePaymentRequest(token, txHash, env));
                    assertEquals("SUCCEEDED", entry.status());
                    assertEquals("BNK-1", entry.executionReference());
                    assertEquals("TR-" + jti, lastIdemKey.get());
                    assertEquals(entry.localCoSignature(), lastCoSig.get());
                    assertEquals(1, bankHits.get());
                }

                // 3. Forged/missing co-signature blocked locally with ZERO outbound bank calls.
                assertThrows(SecurityException.class, () -> connector.execute(
                        "jti-bad", "TR-bad", new BigDecimal("10.00"), "USD", "fp-1", "payload", "forged-sig"));
                assertEquals(1, bankHits.get());

                // 4. Explicit bank 422 rejection -> FAILED; ambiguous 409/500/302/malformed -> UNKNOWN.
                String validInput = "co-sign-test";
                String validSig = kmsSigner.sign(validInput.getBytes(StandardCharsets.UTF_8));
                bankStatus.set(422);
                assertEquals("FAILED", connector.execute(
                        "jti-422", "TR-422", new BigDecimal("10.00"), "USD", "fp-1", validInput, validSig).status());
                for (int ambiguous : new int[] { 409, 500, 302 }) {
                    bankStatus.set(ambiguous);
                    assertEquals("UNKNOWN", connector.execute(
                            "jti-" + ambiguous, "TR-" + ambiguous, new BigDecimal("10.00"), "USD", "fp-1",
                            validInput, validSig).status());
                }
                assertEquals(0, bankRedirectHits.get());

                bankStatus.set(200);
                bankResponseBody.set("{not-json");
                assertEquals("UNKNOWN", connector.execute(
                        "jti-badjson", "TR-badjson", new BigDecimal("10.00"), "USD", "fp-1",
                        validInput, validSig).status());

                // 5. queryStatus resolves SUCCEEDED / FAILED and fails safe to UNKNOWN on 500.
                queryResponseStatus.set("SUCCEEDED");
                assertEquals("SUCCEEDED", connector.queryStatus("BNK-1"));
                queryResponseStatus.set("FAILED");
                assertEquals("FAILED", connector.queryStatus("BNK-2"));
                queryHttpStatus.set(500);
                assertEquals("UNKNOWN", connector.queryStatus("BNK-3"));

                // 6. Remote KMS rejects redirects (302) without following them.
                kmsStatus.set(302);
                assertThrows(IllegalStateException.class, () -> kmsSigner.sign("abc".getBytes(StandardCharsets.UTF_8)));
                assertEquals(0, kmsRedirectHits.get());
                kmsStatus.set(200);

                // 7. Mismatched public key or tampered remote signature fails closed at startup.
                MtlsSslContextFactory mtls = ctx.getBean(MtlsSslContextFactory.class);
                assertThrows(IllegalStateException.class, () -> new HttpKmsGatewaySigner(
                        om, mtls, kmsSignUrl, "kms-tok", "kms-prod-ed25519-1", wrongPubB64));
                tamperKms.set(true);
                assertThrows(IllegalStateException.class, () -> new HttpKmsGatewaySigner(
                        om, mtls, kmsSignUrl, "kms-tok", "kms-prod-ed25519-1", kmsPubB64));
                tamperKms.set(false);
            }

            // 8. Non-HTTPS and userInfo URLs rejected at construction.
            assertThrows(IllegalArgumentException.class, () -> new HttpFinanceConnector(
                    om, kmsPubB64, null, "http://bank.example.com", "tok"));
            assertThrows(IllegalArgumentException.class, () -> new HttpFinanceConnector(
                    om, kmsPubB64, null, "https://user:pass@bank.example.com", "tok"));
            assertThrows(IllegalArgumentException.class, () -> new HttpKmsGatewaySigner(
                    om, null, "http://kms.example.com/sign", "tok", "k1", kmsPubB64));
            assertThrows(IllegalArgumentException.class, () -> new HttpKmsGatewaySigner(
                    om, null, "https://user:pass@kms.example.com/sign", "tok", "k1", kmsPubB64));
        } finally {
            server.stop(0);
        }
    }

    private static HttpsServer startServer(
            Path serverKs, Path trustStore, ObjectMapper om, KeyPair kmsPair,
            AtomicBoolean tamperKms, AtomicInteger kmsStatus, AtomicInteger kmsRedirectHits,
            AtomicInteger bankHits, AtomicInteger bankStatus, AtomicReference<String> bankResponseBody,
            AtomicReference<String> lastIdemKey, AtomicReference<String> lastCoSig,
            AtomicReference<String> queryResponseStatus, AtomicInteger queryHttpStatus,
            AtomicInteger bankRedirectHits) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(serverKs)) {
            ks.load(in, PASSWORD.toCharArray());
        }
        KeyStore ts = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(trustStore)) {
            ts.load(in, PASSWORD.toCharArray());
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, PASSWORD.toCharArray());
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ts);
        SSLContext ssl = SSLContext.getInstance("TLSv1.3");
        ssl.init(kmf.getKeyManagers(), tmf.getTrustManagers(), new SecureRandom());

        HttpsServer server = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int port = server.getAddress().getPort();
        server.setHttpsConfigurator(new HttpsConfigurator(ssl) {
            @Override
            public void configure(HttpsParameters params) {
                SSLParameters sslParams = getSSLContext().getDefaultSSLParameters();
                sslParams.setNeedClientAuth(true);
                params.setSSLParameters(sslParams);
            }
        });

        server.createContext("/kms/sign", exchange -> {
            byte[] raw = exchange.getRequestBody().readAllBytes();
            int code = kmsStatus.get();
            if (code == 302) {
                exchange.getResponseHeaders().add("Location", "https://127.0.0.1:" + port + "/kms-steal");
                exchange.sendResponseHeaders(302, -1);
                exchange.close();
                return;
            }
            JsonNode req = om.readTree(raw);
            byte[] payload = Base64.getDecoder().decode(req.path("payloadBase64").asText());
            String sigB64Url;
            try {
                if (tamperKms.get()) {
                    sigB64Url = Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[64]);
                } else {
                    Signature s = Signature.getInstance("Ed25519");
                    s.initSign(kmsPair.getPrivate());
                    s.update(payload);
                    sigB64Url = Base64.getUrlEncoder().withoutPadding().encodeToString(s.sign());
                }
            } catch (Exception e) {
                exchange.sendResponseHeaders(500, -1);
                exchange.close();
                return;
            }
            byte[] out = om.writeValueAsBytes(Map.of("signatureBase64Url", sigB64Url));
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.createContext("/kms-steal", exchange -> {
            kmsRedirectHits.incrementAndGet();
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        server.createContext("/bank/payments", exchange -> {
            String path = exchange.getRequestURI().getPath();
            if ("GET".equals(exchange.getRequestMethod()) && path.startsWith("/bank/payments/")) {
                int qCode = queryHttpStatus.get();
                if (qCode != 200) {
                    exchange.sendResponseHeaders(qCode, -1);
                    exchange.close();
                    return;
                }
                byte[] out = om.writeValueAsBytes(Map.of("status", queryResponseStatus.get()));
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, out.length);
                exchange.getResponseBody().write(out);
                exchange.close();
                return;
            }
            bankHits.incrementAndGet();
            lastIdemKey.set(exchange.getRequestHeaders().getFirst("Idempotency-Key"));
            lastCoSig.set(exchange.getRequestHeaders().getFirst("X-TrustRail-Co-Signature"));
            exchange.getRequestBody().readAllBytes();
            int code = bankStatus.get();
            if (code == 302) {
                exchange.getResponseHeaders().add("Location", "https://127.0.0.1:" + port + "/bank-steal");
                exchange.sendResponseHeaders(302, -1);
                exchange.close();
                return;
            }
            byte[] out = bankResponseBody.get().getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(code, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.createContext("/bank-steal", exchange -> {
            bankRedirectHits.incrementAndGet();
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        server.start();
        return server;
    }

    private static String signToken(
            ObjectMapper om, KeyPair pair, String kid, String iss, String aud,
            String tenantId, String mandateId, String jti, String txHash) throws Exception {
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
        claims.put("tenant_epoch", 1);
        claims.put("mandate_epoch", 1);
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
