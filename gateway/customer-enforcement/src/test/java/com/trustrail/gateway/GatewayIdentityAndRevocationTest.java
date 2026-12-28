package com.trustrail.gateway;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.HexFormat;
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
import org.springframework.web.server.ResponseStatusException;

class GatewayIdentityAndRevocationTest {

    private static final String PASSWORD = "changeit-test-2026";

    @TempDir
    Path tempDir;

    @Test
    void enforcesCloudPeerIdentityPinningRevocationDenylistCrlAndNoRedirect() throws Exception {
        Path caKs = tempDir.resolve("ca.p12");
        Path caCert = tempDir.resolve("ca.cer");
        Path trustStore = tempDir.resolve("trust.p12");
        Path serverKs = tempDir.resolve("cloud-server.p12");
        Path clientKs = tempDir.resolve("gw-client.p12");

        MtlsSslContextFactoryTest.createCa(caKs, caCert, "CN=TrustRail-GW-P2-CA");
        MtlsSslContextFactoryTest.createTrustStore(trustStore, "ca", caCert);
        MtlsSslContextFactoryTest.createSignedCert(caKs, caCert, serverKs, "server", "CN=cloud-server",
                "san=ip:127.0.0.1,dns:cloud-prod.trustrail.example", "30", null);
        MtlsSslContextFactoryTest.createSignedCert(caKs, caCert, clientKs, "client", "CN=gw-client", null, "30", null);

        X509Certificate serverLeaf = (X509Certificate) loadPkcs12(serverKs).getCertificate("server");
        X509Certificate clientLeaf = (X509Certificate) loadPkcs12(clientKs).getCertificate("client");
        String serverFp = HexFormat.of().formatHex(
                MessageDigest.getInstance("SHA-256").digest(serverLeaf.getEncoded()));
        String clientSerial = clientLeaf.getSerialNumber().toString(16);

        AtomicInteger hits = new AtomicInteger();
        AtomicInteger redirectHits = new AtomicInteger();
        AtomicInteger status = new AtomicInteger(200);
        HttpsServer server = startMtlsServer(serverKs, trustStore, hits, redirectHits, status);
        try {
            String baseUrl = "https://127.0.0.1:" + server.getAddress().getPort();

            // 1. Matching cloud peer SAN succeeds.
            MtlsSslContextFactory pinned = new MtlsSslContextFactory(
                    true, clientKs.toString(), PASSWORD, trustStore.toString(), PASSWORD,
                    "", "", "cloud-prod.trustrail.example");
            HttpCloudControlPlaneClient client = new HttpCloudControlPlaneClient(
                    new ObjectMapper(), pinned, baseUrl, "tenant-1", "bearer-1", true);
            client.confirm("d-1", "TR-1", "SUCCEEDED", "k-1");
            assertEquals(1, hits.get());

            // 2. Wrong expected cloud peer SAN fails handshake with 0 extra hits.
            MtlsSslContextFactory wrongPin = new MtlsSslContextFactory(
                    true, clientKs.toString(), PASSWORD, trustStore.toString(), PASSWORD,
                    "", "", "attacker-cloud.example");
            HttpCloudControlPlaneClient badClient = new HttpCloudControlPlaneClient(
                    new ObjectMapper(), wrongPin, baseUrl, "tenant-1", "bearer-1", true);
            assertThrows(ResponseStatusException.class, () -> badClient.confirm("d-2", "TR-2", "SUCCEEDED", "k-2"));
            assertEquals(1, hits.get());

            // 3. HTTP 302 redirect is NOT followed.
            status.set(302);
            assertThrows(ResponseStatusException.class, () -> client.confirm("d-3", "TR-3", "SUCCEEDED", "k-3"));
            assertEquals(0, redirectHits.get());
            status.set(200);

            // 4. Revoked cloud server fingerprint fails handshake with 0 extra hits.
            MtlsSslContextFactory revokedServer = new MtlsSslContextFactory(
                    true, clientKs.toString(), PASSWORD, trustStore.toString(), PASSWORD,
                    "", serverFp, "cloud-prod.trustrail.example");
            HttpCloudControlPlaneClient revClient = new HttpCloudControlPlaneClient(
                    new ObjectMapper(), revokedServer, baseUrl, "tenant-1", "bearer-1", true);
            assertThrows(ResponseStatusException.class, () -> revClient.confirm("d-4", "TR-4", "SUCCEEDED", "k-4"));
            assertEquals(2, hits.get()); // unchanged from step 3
        } finally {
            server.stop(0);
        }

        // 5. Revoked local client certificate serial fails closed on startup.
        assertThrows(IllegalStateException.class, () -> new MtlsSslContextFactory(
                true, clientKs.toString(), PASSWORD, trustStore.toString(), PASSWORD,
                "", clientSerial, ""));

        // 6. Missing or corrupt CRL file fails closed on startup.
        assertThrows(IllegalStateException.class, () -> new MtlsSslContextFactory(
                true, clientKs.toString(), PASSWORD, trustStore.toString(), PASSWORD,
                tempDir.resolve("missing.crl").toString(), "", ""));
        Path corruptCrl = tempDir.resolve("corrupt.crl");
        Files.writeString(corruptCrl, "not-a-valid-crl");
        assertThrows(IllegalStateException.class, () -> new MtlsSslContextFactory(
                true, clientKs.toString(), PASSWORD, trustStore.toString(), PASSWORD,
                corruptCrl.toString(), "", ""));
    }

    private static HttpsServer startMtlsServer(
            Path serverKeyStore, Path trustStore,
            AtomicInteger hits, AtomicInteger redirectHits, AtomicInteger status) throws Exception {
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
        server.createContext("/api/v1/executions/confirm", exchange -> {
            hits.incrementAndGet();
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
}
