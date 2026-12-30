package com.trustrail.api.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.server.ResponseStatusException;

class SecurityAlertWebhookDispatcherTest {

    private static final String PASSWORD = "changeit-test-2026";
    private static final String ENC_KEY_B64 = Base64.getEncoder()
            .encodeToString("0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8));

    @TempDir
    Path tempDir;

    @Test
    void disabledByDefaultAndRejectsPlaintextHttpUnsafeSchemesAndBlankOrShortSecret() {
        SecurityAlertWebhookDispatcher disabled = new SecurityAlertWebhookDispatcher(null, null, "", "");
        assertFalse(disabled.isEnabled());

        assertThrows(IllegalArgumentException.class,
                () -> new SecurityAlertWebhookDispatcher(null, null, "file:///etc/passwd", "valid-secret-123456"));
        // F-23: plaintext HTTP MUST be rejected.
        assertThrows(IllegalArgumentException.class,
                () -> new SecurityAlertWebhookDispatcher(null, null, "http://alerts.example/hook", "valid-secret-123456"));
        // Blank or short HMAC secrets MUST be rejected (no unsigned alerts).
        assertThrows(IllegalArgumentException.class,
                () -> new SecurityAlertWebhookDispatcher(null, null, "https://alerts.example/hook", ""));
        assertThrows(IllegalArgumentException.class,
                () -> new SecurityAlertWebhookDispatcher(null, null, "https://alerts.example/hook", "too-short"));
    }

    @Test
    void webhookSecretCipherEncryptsWithTenantAadAndRejectsTamperingOrCrossTenantSwap() {
        WebhookSecretCipher cipher = new WebhookSecretCipher(ENC_KEY_B64);
        UUID tenantA = UUID.randomUUID();
        UUID tenantB = UUID.randomUUID();
        String secret = "webhook-hmac-secret-2026-prod";

        String ct1 = cipher.encrypt(tenantA, secret);
        String ct2 = cipher.encrypt(tenantA, secret);
        assertTrue(ct1.startsWith("enc:v1:"));
        assertNotEquals(secret, ct1);
        assertNotEquals(ct1, ct2); // fresh random IV each time
        assertEquals(secret, cipher.decrypt(tenantA, ct1));

        // Copying ciphertext to another tenant MUST fail GCM AAD authentication.
        assertThrows(IllegalStateException.class, () -> cipher.decrypt(tenantB, ct1));
        // Plaintext secret in DB MUST be refused.
        assertThrows(IllegalStateException.class, () -> cipher.decrypt(tenantA, secret));
        // Invalid key length fails closed.
        assertThrows(IllegalStateException.class, () -> new WebhookSecretCipher(
                Base64.getEncoder().encodeToString("short".getBytes(StandardCharsets.UTF_8))));

        // Unconfigured cipher fails closed on configureTenantWebhook.
        WebhookSecretCipher unconfigured = new WebhookSecretCipher("");
        TenantContext ctx = new TenantContext(null) { @Override public void setTenant(UUID t) { } };
        SecurityAlertWebhookDispatcher disp = new SecurityAlertWebhookDispatcher(
                null, ctx, "", "", new EndpointSecurityValidator(true, ""), unconfigured, null);
        TenantActor admin = new TenantActor(tenantA, UUID.randomUUID(), "admin", "ADMIN");
        assertEquals(HttpStatus.SERVICE_UNAVAILABLE, assertThrows(ResponseStatusException.class,
                () -> disp.configureTenantWebhook(admin, "https://127.0.0.1:8443/hook", secret, true)).getStatusCode());
        assertEquals(HttpStatus.UNPROCESSABLE_ENTITY, assertThrows(ResponseStatusException.class,
                () -> disp.configureTenantWebhook(admin, "https://127.0.0.1:8443/hook", "short", true)).getStatusCode());
    }

    @Test
    void deliversHttpsHmacSignedPayloadRetriesTemporaryFailuresAndMovesExhaustedToDeadLetter() throws Exception {
        Path caKs = tempDir.resolve("ca.p12");
        Path caCert = tempDir.resolve("ca.cer");
        Path trustStore = tempDir.resolve("trust.p12");
        Path serverKs = tempDir.resolve("server.p12");
        createCa(caKs, caCert);
        createTrustStore(trustStore, caCert);
        createSignedCert(caKs, caCert, serverKs);

        String secret = "test-webhook-secret-2026";
        String payload = "{\"incidentId\":\"inc-1\",\"severity\":\"CRITICAL\"}";
        UUID tenantId = UUID.randomUUID();
        UUID alertId = UUID.randomUUID();
        WebhookSecretCipher cipher = new WebhookSecretCipher(ENC_KEY_B64);
        String encryptedSecret = cipher.encrypt(tenantId, secret);

        AtomicReference<String> receivedSig = new AtomicReference<>();
        AtomicReference<String> receivedBody = new AtomicReference<>();
        AtomicInteger statusToReturn = new AtomicInteger(500);

        SSLContext serverSsl = sslContext(serverKs, trustStore);
        SSLContext clientSsl = trustOnlyContext(trustStore);
        HttpsServer server = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(serverSsl));
        int port = server.getAddress().getPort();
        String url = "https://127.0.0.1:" + port + "/hook";
        server.createContext("/hook", exchange -> {
            receivedSig.set(exchange.getRequestHeaders().getFirst("X-TrustRail-Signature"));
            receivedBody.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            exchange.sendResponseHeaders(statusToReturn.get(), -1);
            exchange.close();
        });
        server.start();
        try {
            List<String> updates = new ArrayList<>();
            int[] currentAttempts = { 0 };
            String[] currentStatus = { "QUEUED" };
            JdbcTemplate jdbc = new JdbcTemplate() {
                @Override
                public List<Map<String, Object>> queryForList(String sql, Object... args) {
                    if (sql.contains("tenant_alert_webhooks")) {
                        return List.of(Map.of(
                                "webhook_url", url,
                                "hmac_secret_ciphertext", encryptedSecret,
                                "enabled", true));
                    }
                    if ("QUEUED".equals(currentStatus[0])) {
                        return List.of(Map.of(
                                "id", alertId,
                                "incidentId", UUID.randomUUID(),
                                "payload", payload,
                                "attempts", currentAttempts[0],
                                "maxAttempts", 2));
                    }
                    return List.of();
                }

                @Override
                public int update(String sql, Object... args) {
                    updates.add(sql);
                    if (sql.contains("SET status = 'SENT'")) {
                        currentStatus[0] = "SENT";
                    } else if (sql.contains("SET status = 'DEAD_LETTER'")) {
                        currentStatus[0] = "DEAD_LETTER";
                    } else if (sql.contains("SET status = 'QUEUED'")) {
                        currentStatus[0] = "QUEUED";
                        currentAttempts[0] = sql.contains("attempts = 0") ? 0 : ((Number) args[0]).intValue();
                    }
                    return 1;
                }
            };
            TenantContext ctx = new TenantContext(null) { @Override public void setTenant(UUID t) { } };
            EndpointSecurityValidator localValidator = new EndpointSecurityValidator(true, "");
            SecurityAlertWebhookDispatcher dispatcher = new SecurityAlertWebhookDispatcher(
                    jdbc, ctx, "", "", localValidator, cipher, clientSsl);

            // 1. First temporary 500 keeps status='QUEUED' with backoff so scheduler retries!
            Map<String, Object> attempt1 = dispatcher.dispatchQueuedForTenant(tenantId, 10, Instant.now());
            assertEquals(1, attempt1.get("retrying"));
            assertEquals(0, attempt1.get("deadLettered"));
            assertEquals("QUEUED", currentStatus[0]);
            assertEquals(1, currentAttempts[0]);

            // 2. Second failure hits maxAttempts=2 -> transitions to DEAD_LETTER.
            Map<String, Object> attempt2 = dispatcher.dispatchQueuedForTenant(tenantId, 10, Instant.now().plusSeconds(60));
            assertEquals(0, attempt2.get("retrying"));
            assertEquals(1, attempt2.get("deadLettered"));
            assertEquals("DEAD_LETTER", currentStatus[0]);

            // 3. Admin requeues DEAD_LETTER alert -> back to QUEUED, endpoint recovers -> SENT with valid HMAC!
            TenantActor admin = new TenantActor(tenantId, UUID.randomUUID(), "admin", "ADMIN");
            assertEquals("QUEUED", dispatcher.requeueAlert(admin, alertId).get("status"));
            statusToReturn.set(204);
            Map<String, Object> attempt3 = dispatcher.dispatchQueuedForTenant(tenantId, 10, Instant.now().plusSeconds(120));
            assertEquals(1, attempt3.get("sent"));
            assertEquals("SENT", currentStatus[0]);
            assertEquals(payload, receivedBody.get());
            assertEquals("sha256=" + SecurityAlertWebhookDispatcher.hmacSha256Hex(secret, payload), receivedSig.get());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void schedulerIteratesActiveTenantsAndContinuesAfterFailure() {
        UUID tA = UUID.randomUUID();
        UUID tB = UUID.randomUUID();
        List<UUID> seen = new ArrayList<>();
        JdbcTemplate jdbc = new JdbcTemplate() {
            @Override
            public <T> List<T> queryForList(String sql, Class<T> elementType) {
                @SuppressWarnings("unchecked")
                List<T> out = (List<T>) List.of(tA, tB);
                return out;
            }
        };
        SecurityAlertWebhookDispatcher dispatcher = new SecurityAlertWebhookDispatcher(null, null, "", "") {
            @Override
            public Map<String, Object> dispatchQueuedForTenant(UUID tenantId, int limit) {
                if (tenantId.equals(tA)) {
                    throw new RuntimeException("webhook timeout");
                }
                seen.add(tenantId);
                return Map.of("enabled", true, "attempted", 1, "sent", 1, "retrying", 0, "deadLettered", 0, "failed", 0);
            }
        };
        new SecurityAlertWebhookScheduler(jdbc, dispatcher, 10).tick();
        assertEquals(List.of(tB), seen);
    }

    private static SSLContext sslContext(Path ksPath, Path tsPath) throws Exception {
        KeyStore ks = load(ksPath);
        KeyStore ts = load(tsPath);
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, PASSWORD.toCharArray());
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ts);
        SSLContext ssl = SSLContext.getInstance("TLSv1.3");
        ssl.init(kmf.getKeyManagers(), tmf.getTrustManagers(), new SecureRandom());
        return ssl;
    }

    private static SSLContext trustOnlyContext(Path tsPath) throws Exception {
        KeyStore ts = load(tsPath);
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ts);
        SSLContext ssl = SSLContext.getInstance("TLSv1.3");
        ssl.init(null, tmf.getTrustManagers(), new SecureRandom());
        return ssl;
    }

    private static KeyStore load(Path path) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(path)) { ks.load(in, PASSWORD.toCharArray()); }
        return ks;
    }

    private static void createCa(Path caKs, Path caCert) throws Exception {
        keytool("-genkeypair", "-alias", "ca", "-keyalg", "RSA", "-keysize", "2048",
                "-validity", "365", "-dname", "CN=Webhook-Test-CA", "-ext", "bc:c=ca:true",
                "-storetype", "PKCS12", "-keystore", caKs.toString(),
                "-storepass", PASSWORD, "-keypass", PASSWORD);
        keytool("-exportcert", "-alias", "ca", "-keystore", caKs.toString(),
                "-storepass", PASSWORD, "-file", caCert.toString());
    }

    private static void createTrustStore(Path ts, Path caCert) throws Exception {
        keytool("-importcert", "-noprompt", "-alias", "ca", "-file", caCert.toString(),
                "-storetype", "PKCS12", "-keystore", ts.toString(), "-storepass", PASSWORD);
    }

    private static void createSignedCert(Path caKs, Path caCert, Path serverKs) throws Exception {
        Path csr = serverKs.resolveSibling("server.csr");
        Path cer = serverKs.resolveSibling("server.cer");
        keytool("-genkeypair", "-alias", "server", "-keyalg", "RSA", "-keysize", "2048",
                "-validity", "30", "-dname", "CN=127.0.0.1",
                "-storetype", "PKCS12", "-keystore", serverKs.toString(),
                "-storepass", PASSWORD, "-keypass", PASSWORD);
        keytool("-certreq", "-alias", "server", "-keystore", serverKs.toString(),
                "-storepass", PASSWORD, "-file", csr.toString());
        keytool("-gencert", "-alias", "ca", "-keystore", caKs.toString(),
                "-storepass", PASSWORD, "-infile", csr.toString(),
                "-outfile", cer.toString(), "-validity", "30",
                "-ext", "san=ip:127.0.0.1,dns:localhost");
        keytool("-importcert", "-noprompt", "-alias", "ca", "-file", caCert.toString(),
                "-keystore", serverKs.toString(), "-storepass", PASSWORD);
        keytool("-importcert", "-noprompt", "-alias", "server", "-file", cer.toString(),
                "-keystore", serverKs.toString(), "-storepass", PASSWORD);
    }

    private static void keytool(String... args) throws Exception {
        String kt = Path.of(System.getProperty("java.home"), "bin", "keytool").toString();
        String[] cmd = new String[args.length + 1];
        cmd[0] = kt;
        System.arraycopy(args, 0, cmd, 1, args.length);
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        String out = new String(p.getInputStream().readAllBytes());
        assertEquals(0, p.waitFor(), "keytool failed: " + out);
    }
}
