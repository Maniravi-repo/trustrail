package com.trustrail.api.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;

class SecurityAlertWebhookDispatcherTest {

    private static final String PASSWORD = "changeit-test-2026";

    @TempDir
    Path tempDir;

    @Test
    void disabledByDefaultAndRejectsPlaintextHttpAndUnsafeSchemes() {
        SecurityAlertWebhookDispatcher disabled = new SecurityAlertWebhookDispatcher(null, null, "", "");
        assertFalse(disabled.isEnabled());

        assertThrows(IllegalArgumentException.class,
                () -> new SecurityAlertWebhookDispatcher(null, null, "file:///etc/passwd", ""));
        // F-23: plaintext HTTP MUST be rejected.
        assertThrows(IllegalArgumentException.class,
                () -> new SecurityAlertWebhookDispatcher(null, null, "http://alerts.example/hook", "secret"));
    }

    @Test
    void deliversHttpsHmacSignedPayloadAndHandlesServerErrors() throws Exception {
        Path caKs = tempDir.resolve("ca.p12");
        Path caCert = tempDir.resolve("ca.cer");
        Path trustStore = tempDir.resolve("trust.p12");
        Path serverKs = tempDir.resolve("server.p12");
        createCa(caKs, caCert);
        createTrustStore(trustStore, caCert);
        createSignedCert(caKs, caCert, serverKs);

        String secret = "test-webhook-secret-2026";
        String payload = "{\"incidentId\":\"inc-1\",\"severity\":\"CRITICAL\"}";
        AtomicReference<String> receivedSig = new AtomicReference<>();
        AtomicReference<String> receivedBody = new AtomicReference<>();

        SSLContext serverSsl = sslContext(serverKs, trustStore);
        SSLContext clientSsl = trustOnlyContext(trustStore);
        HttpsServer server = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(serverSsl));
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
            EndpointSecurityValidator localValidator = new EndpointSecurityValidator(true, "");
            SecurityAlertWebhookDispatcher okDispatcher = new SecurityAlertWebhookDispatcher(
                    null, null, "https://127.0.0.1:" + port + "/ok", secret, localValidator, clientSsl);
            assertTrue(okDispatcher.isEnabled());
            assertTrue(okDispatcher.deliver(UUID.randomUUID(), UUID.randomUUID(), payload));
            assertEquals(payload, receivedBody.get());
            assertEquals("sha256=" + SecurityAlertWebhookDispatcher.hmacSha256Hex(secret, payload), receivedSig.get());

            SecurityAlertWebhookDispatcher failDispatcher = new SecurityAlertWebhookDispatcher(
                    null, null, "https://127.0.0.1:" + port + "/fail", secret, localValidator, clientSsl);
            assertFalse(failDispatcher.deliver(UUID.randomUUID(), UUID.randomUUID(), payload));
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
            public java.util.Map<String, Object> dispatchQueuedForTenant(UUID tenantId, int limit) {
                if (tenantId.equals(tA)) {
                    throw new RuntimeException("webhook timeout");
                }
                seen.add(tenantId);
                return java.util.Map.of("enabled", true, "attempted", 1, "sent", 1, "failed", 0);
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
