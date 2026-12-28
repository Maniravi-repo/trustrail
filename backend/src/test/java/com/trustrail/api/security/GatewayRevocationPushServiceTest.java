package com.trustrail.api.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.FileTime;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManagerFactory;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsExchange;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class GatewayRevocationPushServiceTest {

    private static final String PASSWORD = "changeit-test-2026";

    @TempDir
    Path tempDir;

    @Test
    void rejectsPlaintextHttpAndInvalidEndpointsWithoutConnecting() throws Exception {
        AtomicInteger hits = new AtomicInteger();
        HttpServer httpServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int port = httpServer.getAddress().getPort();
        httpServer.createContext("/gateway/v1/revocations", exchange -> {
            hits.incrementAndGet();
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        httpServer.start();
        try {
            GatewayRevocationPushService service = new GatewayRevocationPushService(
                    null, new ObjectMapper(), "rev-only-token-2026");
            assertFalse(service.deliver("http://127.0.0.1:" + port, "gw-prod-1", "tenant-1", 4, "mnd-1", 2));
            assertFalse(service.deliver("file:///etc/passwd", "gw-prod-1", "tenant-1", 4, "mnd-1", 2));
            assertFalse(service.deliver("ftp://127.0.0.1:" + port, "gw-prod-1", "tenant-1", 4, "mnd-1", 2));
            assertFalse(service.deliver("", "gw-prod-1", "tenant-1", 4, "mnd-1", 2));
            assertFalse(service.deliver("https://127.0.0.1:" + port, "   ", "tenant-1", 4, "mnd-1", 2));
            assertEquals(0, hits.get());
        } finally {
            httpServer.stop(0);
        }
    }

    @Test
    void enforcesOutboundMtlsCertRotationInvalidCertsAndFailedDelivery() throws Exception {
        Path caKs = tempDir.resolve("ca.p12");
        Path caCert = tempDir.resolve("ca.cer");
        Path trustStore = tempDir.resolve("trust.p12");
        Path serverKs = tempDir.resolve("gw-server.p12");
        Path clientKs1 = tempDir.resolve("cloud-client-1.p12");
        Path clientKs2 = tempDir.resolve("cloud-client-2.p12");
        Path activeClientKs = tempDir.resolve("cloud-active.p12");

        createCa(caKs, caCert, "CN=TrustRail-Rev-CA");
        createTrustStore(trustStore, "ca", caCert);
        createSignedCert(caKs, caCert, serverKs, "server", "CN=127.0.0.1", "san=ip:127.0.0.1,dns:localhost", "30", null);
        createSignedCert(caKs, caCert, clientKs1, "client", "CN=trustrail-cloud-1", null, "30", null);
        createSignedCert(caKs, caCert, clientKs2, "client", "CN=trustrail-cloud-2", null, "30", null);
        Files.copy(clientKs1, activeClientKs, StandardCopyOption.REPLACE_EXISTING);

        Path rogueCaKs = tempDir.resolve("rogue-ca.p12");
        Path rogueCaCert = tempDir.resolve("rogue-ca.cer");
        Path rogueClientKs = tempDir.resolve("rogue-client.p12");
        createCa(rogueCaKs, rogueCaCert, "CN=Rogue-CA");
        createSignedCert(rogueCaKs, rogueCaCert, rogueClientKs, "client", "CN=rogue-cloud", null, "30", null);

        AtomicInteger hits = new AtomicInteger();
        AtomicInteger responseStatus = new AtomicInteger(200);
        AtomicReference<String> revHeader = new AtomicReference<>();
        AtomicReference<String> gwAuthHeader = new AtomicReference<>();
        AtomicReference<String> body = new AtomicReference<>();
        AtomicReference<String> lastClientDn = new AtomicReference<>();

        HttpsServer server = startMtlsServer(serverKs, trustStore, hits, responseStatus,
                revHeader, gwAuthHeader, body, lastClientDn);
        try {
            int port = server.getAddress().getPort();
            String baseUrl = "https://127.0.0.1:" + port;

            // 1. Valid mTLS client auth succeeds and preserves gatewayId + dedicated X-Revocation-Auth.
            RevocationMtlsSslContextFactory mtls = new RevocationMtlsSslContextFactory(
                    true, activeClientKs.toString(), PASSWORD, trustStore.toString(), PASSWORD);
            GatewayRevocationPushService service = new GatewayRevocationPushService(
                    null, new ObjectMapper(), "rev-only-token-2026", mtls, true);

            assertTrue(service.deliver(baseUrl, "gw-prod-1", "tenant-1", 4, "mnd-1", 2));
            assertEquals(1, hits.get());
            assertEquals("rev-only-token-2026", revHeader.get());
            assertNull(gwAuthHeader.get());
            assertTrue(body.get().contains("\"gatewayId\":\"gw-prod-1\""));
            assertTrue(body.get().contains("\"tenantId\":\"tenant-1\""));
            assertTrue(body.get().contains("\"tenantEpoch\":4"));
            assertTrue(body.get().contains("\"mandateEpoch\":2"));
            assertTrue(lastClientDn.get().contains("CN=trustrail-cloud-1"));

            // 2. Certificate hot-rotation works without restarting service.
            Files.copy(clientKs2, activeClientKs, StandardCopyOption.REPLACE_EXISTING);
            Files.setLastModifiedTime(activeClientKs, FileTime.from(Instant.now().plusSeconds(10)));
            assertTrue(service.deliver(baseUrl, "gw-prod-1", "tenant-1", 5, "mnd-1", 3));
            assertEquals(2, hits.get());
            assertTrue(lastClientDn.get().contains("CN=trustrail-cloud-2"));

            // 3. Failed delivery (HTTP 500 and HTTP 401) returns false.
            responseStatus.set(500);
            assertFalse(service.deliver(baseUrl, "gw-prod-1", "tenant-1", 6, "mnd-1", 3));
            responseStatus.set(401);
            assertFalse(service.deliver(baseUrl, "gw-prod-1", "tenant-1", 6, "mnd-1", 3));
            responseStatus.set(200);
            int hitsBeforeInvalid = hits.get();

            // 4. Missing client certificate (trusts server CA, presents NO client cert) rejected by mTLS gateway.
            SSLContext trustOnlyCtx = clientContextWithoutKey(trustStore);
            RevocationMtlsSslContextFactory trustOnlyFactory = new RevocationMtlsSslContextFactory(
                    false, "", "", "", "") {
                @Override public boolean isEnabled() { return true; }
                @Override public SSLContext currentContext() { return trustOnlyCtx; }
            };
            GatewayRevocationPushService noCertService = new GatewayRevocationPushService(
                    null, new ObjectMapper(), "rev-only-token-2026", trustOnlyFactory, true);
            assertFalse(noCertService.deliver(baseUrl, "gw-prod-1", "tenant-1", 7, "mnd-1", 3));
            assertEquals(hitsBeforeInvalid, hits.get());

            // 5. Untrusted client certificate (rogue CA) rejected by mTLS gateway.
            RevocationMtlsSslContextFactory rogueMtls = new RevocationMtlsSslContextFactory(
                    true, rogueClientKs.toString(), PASSWORD, trustStore.toString(), PASSWORD);
            GatewayRevocationPushService rogueService = new GatewayRevocationPushService(
                    null, new ObjectMapper(), "rev-only-token-2026", rogueMtls, true);
            assertFalse(rogueService.deliver(baseUrl, "gw-prod-1", "tenant-1", 7, "mnd-1", 3));
            assertEquals(hitsBeforeInvalid, hits.get());

            // 6. Corrupting active client cert fails closed without hitting gateway.
            Files.writeString(activeClientKs, "corrupt-pkcs12");
            Files.setLastModifiedTime(activeClientKs, FileTime.from(Instant.now().plusSeconds(20)));
            assertFalse(service.deliver(baseUrl, "gw-prod-1", "tenant-1", 8, "mnd-1", 3));
            assertEquals(hitsBeforeInvalid, hits.get());
        } finally {
            server.stop(0);
        }

        // 7. Fail-closed factory & required-mTLS checks.
        assertThrows(IllegalStateException.class, () -> new GatewayRevocationPushService(
                null, new ObjectMapper(), "rev-only-token-2026", null, true));
        assertThrows(IllegalStateException.class, () -> new RevocationMtlsSslContextFactory(
                true, tempDir.resolve("missing.p12").toString(), PASSWORD, trustStore.toString(), PASSWORD));
        assertThrows(IllegalStateException.class, () -> new RevocationMtlsSslContextFactory(
                true, trustStore.toString(), PASSWORD, trustStore.toString(), PASSWORD));
        Path expiredKs = tempDir.resolve("expired.p12");
        createSignedCert(caKs, caCert, expiredKs, "expired", "CN=expired-cloud", null, "1", "2020/01/01 00:00:00");
        assertThrows(IllegalStateException.class, () -> new RevocationMtlsSslContextFactory(
                true, expiredKs.toString(), PASSWORD, trustStore.toString(), PASSWORD));
    }

    private static HttpsServer startMtlsServer(
            Path serverKeyStore, Path trustStore, AtomicInteger hits, AtomicInteger responseStatus,
            AtomicReference<String> revHeader, AtomicReference<String> gwAuthHeader,
            AtomicReference<String> body, AtomicReference<String> lastClientDn) throws Exception {
        KeyStore ks = loadPkcs12(serverKeyStore);
        KeyStore ts = loadPkcs12(trustStore);
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, PASSWORD.toCharArray());
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ts);
        SSLContext ssl = SSLContext.getInstance("TLSv1.3");
        ssl.init(kmf.getKeyManagers(), tmf.getTrustManagers(), new SecureRandom());

        HttpsServer server = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(ssl) {
            @Override
            public void configure(HttpsParameters params) {
                SSLParameters sslParams = getSSLContext().getDefaultSSLParameters();
                sslParams.setNeedClientAuth(true);
                params.setSSLParameters(sslParams);
            }
        });
        server.createContext("/gateway/v1/revocations", exchange -> {
            if (exchange instanceof HttpsExchange httpsExchange) {
                Certificate[] peer = httpsExchange.getSSLSession().getPeerCertificates();
                if (peer.length > 0 && peer[0] instanceof X509Certificate x509) {
                    lastClientDn.set(x509.getSubjectX500Principal().getName());
                }
            }
            hits.incrementAndGet();
            revHeader.set(exchange.getRequestHeaders().getFirst("X-Revocation-Auth"));
            gwAuthHeader.set(exchange.getRequestHeaders().getFirst("X-Gateway-Auth"));
            body.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            exchange.sendResponseHeaders(responseStatus.get(), -1);
            exchange.close();
        });
        server.start();
        return server;
    }

    private static SSLContext clientContextWithoutKey(Path trustStore) throws Exception {
        KeyStore ts = loadPkcs12(trustStore);
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ts);
        SSLContext ssl = SSLContext.getInstance("TLSv1.3");
        ssl.init(null, tmf.getTrustManagers(), new SecureRandom());
        return ssl;
    }

    private static KeyStore loadPkcs12(Path path) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(path)) {
            ks.load(in, PASSWORD.toCharArray());
        }
        return ks;
    }

    private static void createCa(Path caKeyStore, Path caCert, String dname) throws Exception {
        runKeytool("-genkeypair", "-alias", "ca", "-keyalg", "RSA", "-keysize", "2048",
                "-validity", "365", "-dname", dname, "-ext", "bc:c=ca:true",
                "-storetype", "PKCS12", "-keystore", caKeyStore.toString(),
                "-storepass", PASSWORD, "-keypass", PASSWORD);
        runKeytool("-exportcert", "-alias", "ca", "-keystore", caKeyStore.toString(),
                "-storepass", PASSWORD, "-file", caCert.toString());
    }

    private static void createTrustStore(Path trustStore, String alias, Path cert) throws Exception {
        runKeytool("-importcert", "-noprompt", "-alias", alias, "-file", cert.toString(),
                "-storetype", "PKCS12", "-keystore", trustStore.toString(),
                "-storepass", PASSWORD);
    }

    private static void createSignedCert(
            Path caKeyStore, Path caCert, Path targetKs, String alias,
            String dname, String ext, String validityDays, String startDate) throws Exception {
        Path csr = targetKs.resolveSibling(targetKs.getFileName() + ".csr");
        Path signed = targetKs.resolveSibling(targetKs.getFileName() + ".cer");
        runKeytool("-genkeypair", "-alias", alias, "-keyalg", "RSA", "-keysize", "2048",
                "-validity", validityDays, "-dname", dname,
                "-storetype", "PKCS12", "-keystore", targetKs.toString(),
                "-storepass", PASSWORD, "-keypass", PASSWORD);
        runKeytool("-certreq", "-alias", alias, "-keystore", targetKs.toString(),
                "-storepass", PASSWORD, "-file", csr.toString());
        List<String> gencertArgs = new ArrayList<>(List.of(
                "-gencert", "-alias", "ca", "-keystore", caKeyStore.toString(),
                "-storepass", PASSWORD, "-infile", csr.toString(),
                "-outfile", signed.toString(), "-validity", validityDays));
        if (ext != null && !ext.isBlank()) {
            gencertArgs.add("-ext");
            gencertArgs.add(ext);
        }
        if (startDate != null && !startDate.isBlank()) {
            gencertArgs.add("-startdate");
            gencertArgs.add(startDate);
        }
        runKeytool(gencertArgs.toArray(String[]::new));
        runKeytool("-importcert", "-noprompt", "-alias", "ca", "-file", caCert.toString(),
                "-keystore", targetKs.toString(), "-storepass", PASSWORD);
        runKeytool("-importcert", "-noprompt", "-alias", alias, "-file", signed.toString(),
                "-keystore", targetKs.toString(), "-storepass", PASSWORD);
    }

    private static void runKeytool(String... args) throws Exception {
        String keytool = Path.of(System.getProperty("java.home"), "bin", "keytool").toString();
        String[] cmd = new String[args.length + 1];
        cmd[0] = keytool;
        System.arraycopy(args, 0, cmd, 1, args.length);
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        String out = new String(p.getInputStream().readAllBytes());
        int exit = p.waitFor();
        assertEquals(0, exit, "keytool failed: " + out);
    }
}
