package com.trustrail.api.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManagerFactory;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class GatewayIdentityAndRevocationTest {

    private static final String PASSWORD = "changeit-test-2026";

    @TempDir
    Path tempDir;

    @Test
    void enforcesSanToGatewayIdBindingRevocationDenylistCrlAndNoRedirect() throws Exception {
        Path caKs = tempDir.resolve("ca.p12");
        Path caCert = tempDir.resolve("ca.cer");
        Path trustStore = tempDir.resolve("trust.p12");
        Path serverKs = tempDir.resolve("gw-server.p12");
        Path clientKs = tempDir.resolve("cloud-client.p12");

        createCa(caKs, caCert, "CN=TrustRail-P2-CA");
        createTrustStore(trustStore, "ca", caCert);
        // Server cert bound to DNS gw-prod-1 and URI urn:trustrail:gateway:gw-uri-1.
        createSignedCert(caKs, caCert, serverKs, "server", "CN=gw-server",
                "san=ip:127.0.0.1,dns:gw-prod-1,uri:urn:trustrail:gateway:gw-uri-1", "30");
        createSignedCert(caKs, caCert, clientKs, "client", "CN=cloud-client", null, "30");

        X509Certificate serverLeaf = (X509Certificate) loadPkcs12(serverKs).getCertificate("server");
        X509Certificate clientLeaf = (X509Certificate) loadPkcs12(clientKs).getCertificate("client");
        String serverFp = HexFormat.of().formatHex(
                MessageDigest.getInstance("SHA-256").digest(serverLeaf.getEncoded()));
        String clientSerial = clientLeaf.getSerialNumber().toString(16);

        AtomicInteger revocationHits = new AtomicInteger();
        AtomicInteger redirectHits = new AtomicInteger();
        AtomicInteger status = new AtomicInteger(200);
        HttpsServer server = startMtlsServer(serverKs, trustStore, revocationHits, redirectHits, status);
        try {
            String url = "https://127.0.0.1:" + server.getAddress().getPort();
            EndpointSecurityValidator localAllowed = new EndpointSecurityValidator(true, "");

            // 1. Matching DNS SAN and URI SAN succeed.
            RevocationMtlsSslContextFactory pinned = new RevocationMtlsSslContextFactory(
                    true, clientKs.toString(), PASSWORD, trustStore.toString(), PASSWORD, "", "", true);
            GatewayRevocationPushService svc = new GatewayRevocationPushService(
                    null, new ObjectMapper(), "rev-token", pinned, true, localAllowed);
            assertTrue(svc.deliver(url, "gw-prod-1", "tenant-1", 2, "mnd-1", 1));
            assertTrue(svc.deliver(url, "gw-uri-1", "tenant-1", 3, "mnd-1", 1));
            assertEquals(2, revocationHits.get());

            // 2. Unregistered / mismatched gatewayId aborts TLS handshake BEFORE sending X-Revocation-Auth.
            assertFalse(svc.deliver(url, "gw-other-2", "tenant-1", 4, "mnd-1", 1));
            assertEquals(2, revocationHits.get());

            // 3. HTTP 302 redirect is NOT followed.
            status.set(302);
            assertFalse(svc.deliver(url, "gw-prod-1", "tenant-1", 5, "mnd-1", 1));
            assertEquals(0, redirectHits.get());
            status.set(200);

            // 4. Revoked server certificate SHA-256 fingerprint aborts TLS handshake with 0 hits.
            RevocationMtlsSslContextFactory revokedServer = new RevocationMtlsSslContextFactory(
                    true, clientKs.toString(), PASSWORD, trustStore.toString(), PASSWORD, "", serverFp, true);
            GatewayRevocationPushService revSvc = new GatewayRevocationPushService(
                    null, new ObjectMapper(), "rev-token", revokedServer, true, localAllowed);
            assertFalse(revSvc.deliver(url, "gw-prod-1", "tenant-1", 6, "mnd-1", 1));
            assertEquals(3, revocationHits.get()); // unchanged from step 3
        } finally {
            server.stop(0);
        }

        // 5. Revoked local client certificate serial fails closed on startup.
        assertThrows(IllegalStateException.class, () -> new RevocationMtlsSslContextFactory(
                true, clientKs.toString(), PASSWORD, trustStore.toString(), PASSWORD, "", clientSerial, true));

        // 6. Missing or corrupt CRL file fails closed on startup.
        assertThrows(IllegalStateException.class, () -> new RevocationMtlsSslContextFactory(
                true, clientKs.toString(), PASSWORD, trustStore.toString(), PASSWORD,
                tempDir.resolve("missing.crl").toString(), "", true));
        Path corruptCrl = tempDir.resolve("corrupt.crl");
        Files.writeString(corruptCrl, "not-a-valid-crl");
        assertThrows(IllegalStateException.class, () -> new RevocationMtlsSslContextFactory(
                true, clientKs.toString(), PASSWORD, trustStore.toString(), PASSWORD,
                corruptCrl.toString(), "", true));
    }

    private static HttpsServer startMtlsServer(
            Path serverKeyStore, Path trustStore,
            AtomicInteger revHits, AtomicInteger redirectHits, AtomicInteger status) throws Exception {
        KeyStore ks = loadPkcs12(serverKeyStore);
        KeyStore ts = loadPkcs12(trustStore);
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
        server.createContext("/gateway/v1/revocations", exchange -> {
            revHits.incrementAndGet();
            exchange.getRequestBody().readAllBytes();
            int code = status.get();
            if (code == 302) {
                exchange.getResponseHeaders().add("Location", "https://127.0.0.1:" + port + "/steal");
            }
            exchange.sendResponseHeaders(code, -1);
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
            String dname, String ext, String validityDays) throws Exception {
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
