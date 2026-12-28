package com.trustrail.gateway;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.FileTime;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManagerFactory;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.web.server.ResponseStatusException;

class MtlsSslContextFactoryTest {

    private static final String PASSWORD = "changeit-test-2026";

    @TempDir
    Path tempDir;

    @Test
    void enforcesLiveMutualTlsCertificateRotationAndFailClosedValidation() throws Exception {
        // Build real test CA + server cert (SAN=127.0.0.1) + two valid client certs + rogue CA client cert.
        Path caKeyStore = tempDir.resolve("ca.p12");
        Path caCert = tempDir.resolve("ca.cer");
        Path trustStore = tempDir.resolve("trust.p12");
        Path serverKeyStore = tempDir.resolve("server.p12");
        Path clientKeyStore1 = tempDir.resolve("client-1.p12");
        Path clientKeyStore2 = tempDir.resolve("client-2.p12");
        Path activeClientKeyStore = tempDir.resolve("client-active.p12");

        createCa(caKeyStore, caCert, "CN=TrustRail-Test-CA");
        createTrustStore(trustStore, "test-ca", caCert);
        createSignedCert(caKeyStore, caCert, serverKeyStore, "server", "CN=127.0.0.1", "san=ip:127.0.0.1,dns:localhost", "30", null);
        createSignedCert(caKeyStore, caCert, clientKeyStore1, "client", "CN=trustrail-gw-1", null, "30", null);
        createSignedCert(caKeyStore, caCert, clientKeyStore2, "client", "CN=trustrail-gw-2", null, "30", null);
        Files.copy(clientKeyStore1, activeClientKeyStore, StandardCopyOption.REPLACE_EXISTING);

        Path rogueCaKs = tempDir.resolve("rogue-ca.p12");
        Path rogueCaCert = tempDir.resolve("rogue-ca.cer");
        Path rogueClientKs = tempDir.resolve("rogue-client.p12");
        createCa(rogueCaKs, rogueCaCert, "CN=Rogue-CA");
        createSignedCert(rogueCaKs, rogueCaCert, rogueClientKs, "client", "CN=attacker-gw", null, "30", null);

        // Start live HTTPS server requiring client authentication (mTLS).
        AtomicInteger handled = new AtomicInteger();
        AtomicReference<String> lastClientDn = new AtomicReference<>();
        HttpsServer server = startMtlsServer(serverKeyStore, trustStore, handled, lastClientDn);
        try {
            int port = server.getAddress().getPort();
            String baseUrl = "https://127.0.0.1:" + port;

            // 1. Valid client certificate succeeds through HttpCloudControlPlaneClient.
            MtlsSslContextFactory factory = new MtlsSslContextFactory(
                    true, activeClientKeyStore.toString(), PASSWORD, trustStore.toString(), PASSWORD);
            assertTrue(factory.isEnabled());
            SSLContext firstCtx = factory.currentContext();
            assertEquals("TLSv1.3", firstCtx.getProtocol());

            HttpCloudControlPlaneClient client = new HttpCloudControlPlaneClient(
                    new ObjectMapper(), factory, baseUrl, "tenant-1", "bearer-1", true);
            client.confirm("dec-1", "TR-1", "SUCCEEDED", "idem-1");
            assertEquals(1, handled.get());
            assertTrue(lastClientDn.get().contains("CN=trustrail-gw-1"));

            // 2. Request WITHOUT client certificate is rejected by TLS 1.3 server (SSLException or closed-connection IOException).
            HttpClient noClientCert = HttpClient.newBuilder()
                    .sslContext(clientContextWithoutKey(trustStore))
                    .build();
            HttpRequest probe = HttpRequest.newBuilder(URI.create(baseUrl + "/api/v1/executions/confirm"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{}"))
                    .build();
            assertThrows(IOException.class, () -> noClientCert.send(probe, HttpResponse.BodyHandlers.discarding()));
            assertEquals(1, handled.get());

            // 3. Request with UNTRUSTED client certificate (rogue CA) is rejected during TLS handshake.
            MtlsSslContextFactory rogueFactory = new MtlsSslContextFactory(
                    true, rogueClientKs.toString(), PASSWORD, trustStore.toString(), PASSWORD);
            HttpCloudControlPlaneClient rogueClient = new HttpCloudControlPlaneClient(
                    new ObjectMapper(), rogueFactory, baseUrl, "tenant-1", "bearer-1", true);
            assertThrows(ResponseStatusException.class,
                    () -> rogueClient.confirm("dec-rogue", "TR-rogue", "SUCCEEDED", "idem-rogue"));
            assertEquals(1, handled.get());

            // 4. Hot-rotate client certificate on disk -> next request on SAME client uses new cert without interruption.
            Files.copy(clientKeyStore2, activeClientKeyStore, StandardCopyOption.REPLACE_EXISTING);
            Files.setLastModifiedTime(activeClientKeyStore, FileTime.from(Instant.now().plusSeconds(10)));
            SSLContext rotatedCtx = factory.currentContext();
            assertNotNull(rotatedCtx);
            assertNotSame(firstCtx, rotatedCtx);
            client.confirm("dec-2", "TR-2", "SUCCEEDED", "idem-2");
            assertEquals(2, handled.get());
            assertTrue(lastClientDn.get().contains("CN=trustrail-gw-2"));

            // 5. Corrupting active keystore fails closed and sends ZERO requests.
            Files.writeString(activeClientKeyStore, "not-a-valid-pkcs12-store");
            Files.setLastModifiedTime(activeClientKeyStore, FileTime.from(Instant.now().plusSeconds(20)));
            assertThrows(ResponseStatusException.class,
                    () -> client.confirm("dec-3", "TR-3", "SUCCEEDED", "idem-3"));
            assertEquals(2, handled.get());
        } finally {
            server.stop(0);
        }

        // 6. Fail-closed startup checks: missing, wrong password, directory, corrupt bytes, cert-only store, expired cert.
        assertThrows(IllegalStateException.class, () -> new MtlsSslContextFactory(
                true, tempDir.resolve("missing.p12").toString(), PASSWORD, trustStore.toString(), PASSWORD));
        assertThrows(IllegalStateException.class, () -> new MtlsSslContextFactory(
                true, clientKeyStore1.toString(), "wrong-pass", trustStore.toString(), PASSWORD));
        assertThrows(IllegalStateException.class, () -> new MtlsSslContextFactory(
                true, tempDir.toString(), PASSWORD, trustStore.toString(), PASSWORD));

        Path corrupt = tempDir.resolve("corrupt.p12");
        Files.writeString(corrupt, "corrupt-bytes");
        assertThrows(IllegalStateException.class, () -> new MtlsSslContextFactory(
                true, corrupt.toString(), PASSWORD, trustStore.toString(), PASSWORD));

        // Cert-only truststore passed as client keystore must fail (no private key entry).
        assertThrows(IllegalStateException.class, () -> new MtlsSslContextFactory(
                true, trustStore.toString(), PASSWORD, trustStore.toString(), PASSWORD));

        // Expired client certificate must fail closed.
        Path expiredKs = tempDir.resolve("expired.p12");
        createSignedCert(caKeyStore, caCert, expiredKs, "expired", "CN=expired-gw", null, "1", "2020/01/01 00:00:00");
        assertThrows(IllegalStateException.class, () -> new MtlsSslContextFactory(
                true, expiredKs.toString(), PASSWORD, trustStore.toString(), PASSWORD));
    }

    static HttpsServer startMtlsServer(
            Path serverKeyStore, Path trustStore,
            AtomicInteger handled, AtomicReference<String> lastClientDn) throws Exception {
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
        server.createContext("/api/v1/executions/confirm", exchange -> {
            if (exchange instanceof com.sun.net.httpserver.HttpsExchange httpsExchange) {
                Certificate[] peer = httpsExchange.getSSLSession().getPeerCertificates();
                if (peer.length > 0 && peer[0] instanceof X509Certificate x509) {
                    lastClientDn.set(x509.getSubjectX500Principal().getName());
                }
            }
            handled.incrementAndGet();
            exchange.getRequestBody().readAllBytes();
            exchange.sendResponseHeaders(200, -1);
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

    static void createCa(Path caKeyStore, Path caCert, String dname) throws Exception {
        runKeytool("-genkeypair", "-alias", "ca", "-keyalg", "RSA", "-keysize", "2048",
                "-validity", "365", "-dname", dname, "-ext", "bc:c=ca:true",
                "-storetype", "PKCS12", "-keystore", caKeyStore.toString(),
                "-storepass", PASSWORD, "-keypass", PASSWORD);
        runKeytool("-exportcert", "-alias", "ca", "-keystore", caKeyStore.toString(),
                "-storepass", PASSWORD, "-file", caCert.toString());
    }

    static void createTrustStore(Path trustStore, String alias, Path cert) throws Exception {
        runKeytool("-importcert", "-noprompt", "-alias", alias, "-file", cert.toString(),
                "-storetype", "PKCS12", "-keystore", trustStore.toString(),
                "-storepass", PASSWORD);
    }

    static void createSignedCert(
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

        java.util.List<String> gencertArgs = new java.util.ArrayList<>(java.util.List.of(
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

    static void runKeytool(String... args) throws Exception {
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
