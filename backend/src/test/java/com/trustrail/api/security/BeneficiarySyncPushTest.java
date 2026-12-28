package com.trustrail.api.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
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
import com.trustrail.api.authorization.DecisionSigningService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class BeneficiarySyncPushTest {

    private static final String PASSWORD = "changeit-test-2026";

    @TempDir
    Path tempDir;

    @Test
    void deliversEd25519SignedBeneficiaryRevocationOverMtlsAndEnforcesSsrf() throws Exception {
        Path caKs = tempDir.resolve("ca.p12");
        Path caCert = tempDir.resolve("ca.cer");
        Path trustStore = tempDir.resolve("trust.p12");
        Path serverKs = tempDir.resolve("gw-server.p12");
        Path clientKs = tempDir.resolve("cloud-client.p12");
        createCa(caKs, caCert, "CN=TrustRail-BenSync-CA");
        createTrustStore(trustStore, "ca", caCert);
        createSignedCert(caKs, caCert, serverKs, "server", "CN=127.0.0.1", "san=ip:127.0.0.1,dns:gw-ben-1", "30");
        createSignedCert(caKs, caCert, clientKs, "client", "CN=cloud-ben-push", null, "30");

        KeyPair kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        DecisionSigningService signer = new DecisionSigningService(
                Base64.getEncoder().encodeToString(kp.getPrivate().getEncoded()),
                Base64.getEncoder().encodeToString(kp.getPublic().getEncoded()),
                "tenant-a-kms-k1");

        AtomicInteger hits = new AtomicInteger();
        AtomicReference<String> revHeader = new AtomicReference<>();
        AtomicReference<String> body = new AtomicReference<>();
        HttpsServer server = startMtlsServer(serverKs, trustStore, hits, revHeader, body);
        try {
            String url = "https://127.0.0.1:" + server.getAddress().getPort();
            ObjectMapper om = new ObjectMapper();
            RevocationMtlsSslContextFactory mtls = new RevocationMtlsSslContextFactory(
                    true, clientKs.toString(), PASSWORD, trustStore.toString(), PASSWORD, "", "", true);

            // 1. Default SSRF-enforced service MUST block loopback with 0 hits.
            GatewayRevocationPushService strictService = new GatewayRevocationPushService(
                    null, om, "rev-secret-1", mtls, true, new EndpointSecurityValidator(false, ""));
            assertFalse(strictService.deliverBeneficiaryUpdate(
                    url, "gw-ben-1", "tenant-a", "sup-1", "ba-1", "fp-v1", 2, "REVOKED", 1700000000L, signer));
            assertEquals(0, hits.get());

            // 2. Loopback test harness delivers signed REVOKED payload over live TLS 1.3 mTLS.
            GatewayRevocationPushService harness = new GatewayRevocationPushService(
                    null, om, "rev-secret-1", mtls, true, new EndpointSecurityValidator(true, ""));
            assertTrue(harness.deliverBeneficiaryUpdate(
                    url, "gw-ben-1", "tenant-a", "sup-1", "ba-1", "fp-v1", 2, "REVOKED", 1700000000L, signer));
            assertEquals(1, hits.get());
            assertEquals("rev-secret-1", revHeader.get());

            JsonNode sent = om.readTree(body.get());
            assertEquals("gw-ben-1", sent.path("gatewayId").asText());
            assertEquals("tenant-a", sent.path("tenantId").asText());
            assertEquals("sup-1", sent.path("supplierId").asText());
            assertEquals("ba-1", sent.path("bankAccountId").asText());
            assertEquals("fp-v1", sent.path("accountFingerprint").asText());
            assertEquals(2, sent.path("accountVersion").asInt());
            assertEquals("REVOKED", sent.path("status").asText());
            assertEquals("tenant-a-kms-k1", sent.path("keyId").asText());

            String canonical = GatewayRevocationPushService.canonicalBeneficiaryUpdateInput(
                    "gw-ben-1", "tenant-a", "sup-1", "ba-1", "fp-v1", 2, "REVOKED", 1700000000L);
            assertTrue(DecisionSigningService.verifyEd25519(
                    signer.publicKeyX509Base64(),
                    canonical.getBytes(StandardCharsets.UTF_8),
                    sent.path("signature").asText()));
        } finally {
            server.stop(0);
        }
    }

    private static HttpsServer startMtlsServer(
            Path serverKeyStore, Path trustStore, AtomicInteger hits,
            AtomicReference<String> revHeader, AtomicReference<String> body) throws Exception {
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
                SSLParameters p = getSSLContext().getDefaultSSLParameters();
                p.setNeedClientAuth(true);
                params.setSSLParameters(p);
            }
        });
        server.createContext("/gateway/v1/beneficiaries", exchange -> {
            hits.incrementAndGet();
            revHeader.set(exchange.getRequestHeaders().getFirst("X-Revocation-Auth"));
            body.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        server.start();
        return server;
    }

    private static KeyStore loadPkcs12(Path path) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(path)) { ks.load(in, PASSWORD.toCharArray()); }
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
                "-storetype", "PKCS12", "-keystore", trustStore.toString(), "-storepass", PASSWORD);
    }

    private static void createSignedCert(
            Path caKeyStore, Path caCert, Path targetKs, String alias, String dname, String ext, String days) throws Exception {
        Path csr = targetKs.resolveSibling(targetKs.getFileName() + ".csr");
        Path signed = targetKs.resolveSibling(targetKs.getFileName() + ".cer");
        runKeytool("-genkeypair", "-alias", alias, "-keyalg", "RSA", "-keysize", "2048",
                "-validity", days, "-dname", dname,
                "-storetype", "PKCS12", "-keystore", targetKs.toString(),
                "-storepass", PASSWORD, "-keypass", PASSWORD);
        runKeytool("-certreq", "-alias", alias, "-keystore", targetKs.toString(),
                "-storepass", PASSWORD, "-file", csr.toString());
        List<String> args = new java.util.ArrayList<>(List.of(
                "-gencert", "-alias", "ca", "-keystore", caKeyStore.toString(),
                "-storepass", PASSWORD, "-infile", csr.toString(),
                "-outfile", signed.toString(), "-validity", days));
        if (ext != null) { args.add("-ext"); args.add(ext); }
        runKeytool(args.toArray(String[]::new));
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
        assertEquals(0, p.waitFor(), "keytool failed: " + out);
    }
}
