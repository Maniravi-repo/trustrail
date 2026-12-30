package com.trustrail.api.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManagerFactory;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import com.trustrail.api.authorization.DecisionSigner;
import com.trustrail.api.authorization.DecisionSigningService;
import com.trustrail.api.authorization.TenantDecisionSignerResolver;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.BeanCreationException;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.support.PropertySourcesPlaceholderConfigurer;
import org.springframework.core.env.MapPropertySource;
import org.springframework.jdbc.core.JdbcTemplate;

class BackendProductionConfigValidatorTest {

    private static final String PASSWORD = "changeit-test-2026";

    @TempDir
    Path tempDir;

    @Configuration
    static class BaseConfig {
        @Bean
        static PropertySourcesPlaceholderConfigurer propertyConfigurer() {
            return new PropertySourcesPlaceholderConfigurer();
        }

        @Bean
        ObjectMapper objectMapper() {
            return new ObjectMapper();
        }

        @Bean
        JdbcTemplate jdbcTemplate() {
            return new JdbcTemplate(new org.springframework.jdbc.datasource.DriverManagerDataSource());
        }
    }

    @Test
    void enforcesRevocationMtlsAndNonEphemeralSigningKeyInProduction() throws Exception {
        Path caKs = tempDir.resolve("ca.p12");
        Path caCert = tempDir.resolve("ca.cer");
        Path trustStore = tempDir.resolve("trust.p12");
        Path serverKs = tempDir.resolve("gw-server.p12");
        Path clientKs = tempDir.resolve("cloud-client.p12");
        Path expiredKs = tempDir.resolve("expired.p12");
        Path corruptKs = tempDir.resolve("corrupt.p12");

        createCa(caKs, caCert, "CN=TrustRail-Backend-Prod-CA");
        createTrustStore(trustStore, "ca", caCert);
        createSignedCert(caKs, caCert, serverKs, "server", "CN=127.0.0.1", "san=ip:127.0.0.1,dns:localhost,dns:gw-prod-1", "30", null);
        createSignedCert(caKs, caCert, clientKs, "client", "CN=trustrail-cloud-prod", null, "30", null);
        createSignedCert(caKs, caCert, expiredKs, "client", "CN=expired-cloud", null, "1", "2020/01/01 00:00:00");
        Files.writeString(corruptKs, "not-a-pkcs12-store");

        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        KeyPair otherPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        String privB64 = Base64.getEncoder().encodeToString(pair.getPrivate().getEncoded());
        String pubB64 = Base64.getEncoder().encodeToString(pair.getPublic().getEncoded());
        String wrongPubB64 = Base64.getEncoder().encodeToString(otherPair.getPublic().getEncoded());

        Map<String, Object> valid = baseProdProps(clientKs, trustStore);

        // 1. Valid production configuration starts cleanly with a hardware-backed DecisionSigner:
        //    - loopback 127.0.0.1 is rejected by EndpointSecurityValidator (SSRF protection)
        //    - live mTLS handshake with SAN-to-gatewayId binding succeeds when loopback is allowed for the test harness
        AtomicInteger hits = new AtomicInteger();
        AtomicReference<String> revHeader = new AtomicReference<>();
        AtomicReference<String> body = new AtomicReference<>();
        HttpsServer server = startMtlsServer(serverKs, trustStore, hits, revHeader, body);
        try (AnnotationConfigApplicationContext ctx = startContextWithSigner(valid, hardwareSigner(pubB64))) {
            GatewayRevocationPushService prodService = ctx.getBean(GatewayRevocationPushService.class);
            String url = "https://127.0.0.1:" + server.getAddress().getPort();
            assertFalse(prodService.deliver(url, "gw-prod-1", "tenant-1", 3, "mnd-1", 1));
            assertEquals(0, hits.get());

            GatewayRevocationPushService localHarnessService = new GatewayRevocationPushService(
                    null, new ObjectMapper(), "rev-prod-token-2026",
                    ctx.getBean(RevocationMtlsSslContextFactory.class), true,
                    new EndpointSecurityValidator(true, ""));
            assertTrue(localHarnessService.deliver(url, "gw-prod-1", "tenant-1", 3, "mnd-1", 1));
            assertEquals(1, hits.get());
            assertEquals("rev-prod-token-2026", revHeader.get());
            assertTrue(body.get().contains("\"gatewayId\":\"gw-prod-1\""));
        } finally {
            server.stop(0);
        }

        // 2. push-mtls.enabled=false MUST fail startup (blocked by GatewayRevocationPushService & validator).
        Map<String, Object> noMtls = new HashMap<>(valid);
        noMtls.put("trustrail.gateway.push-mtls.enabled", "false");
        String noMtlsMsg = rootMessage(assertThrows(BeanCreationException.class, () -> startContext(noMtls)));
        assertTrue(noMtlsMsg.contains("Outbound mTLS is required") || noMtlsMsg.contains("push-mtls.enabled"));
        // Also prove validator independently rejects push-mtls.enabled=false even if required=false.
        Map<String, Object> noMtlsBothOff = new HashMap<>(noMtls);
        noMtlsBothOff.put("trustrail.gateway.push-mtls.required", "false");
        String bothOffMsg = rootMessage(assertThrows(BeanCreationException.class, () -> startContext(noMtlsBothOff)));
        assertTrue(bothOffMsg.contains("push-mtls.enabled"));
        assertTrue(bothOffMsg.contains("push-mtls.required"));

        // 3. push-mtls.required=false MUST fail startup.
        Map<String, Object> notRequired = new HashMap<>(valid);
        notRequired.put("trustrail.gateway.push-mtls.required", "false");
        assertTrue(rootMessage(assertThrows(BeanCreationException.class, () -> startContext(notRequired)))
                .contains("push-mtls.required"));

        // 4. Blank push-auth-token MUST fail startup.
        Map<String, Object> blankToken = new HashMap<>(valid);
        blankToken.put("trustrail.gateway.push-auth-token", "");
        assertTrue(rootMessage(assertThrows(BeanCreationException.class, () -> startContext(blankToken)))
                .contains("push-auth-token"));

        // 5. Missing, corrupt, cert-only, wrong-password, and expired PKCS#12 stores MUST fail startup.
        for (String badPath : List.of(
                tempDir.resolve("missing.p12").toString(),
                corruptKs.toString(),
                trustStore.toString(),
                expiredKs.toString())) {
            Map<String, Object> badStore = new HashMap<>(valid);
            badStore.put("trustrail.gateway.push-mtls.key-store-path", badPath);
            assertThrows(BeanCreationException.class, () -> startContext(badStore));
        }
        Map<String, Object> badPass = new HashMap<>(valid);
        badPass.put("trustrail.gateway.push-mtls.key-store-password", "wrong-password");
        assertThrows(BeanCreationException.class, () -> startContext(badPass));

        // 6. Ephemeral DecisionSigningService MUST fail startup.
        Map<String, Object> ephemeral = new HashMap<>(valid);
        ephemeral.put("trustrail.authorization.signing.provider", "env");
        ephemeral.put("trustrail.authorization.signing-key-pkcs8-base64", "");
        ephemeral.put("trustrail.authorization.signing-key-public-x509-base64", "");
        assertTrue(rootMessage(assertThrows(BeanCreationException.class, () -> startContext(ephemeral)))
                .contains("ephemeral"));

        // 7. Mismatched Ed25519 key pair MUST fail initialization.
        assertThrows(IllegalStateException.class,
                () -> new DecisionSigningService(privB64, wrongPubB64, "prod-k1"));

        // 8. Software DecisionSigningService MUST fail production startup EVEN when require-hardware-backed-signer=false.
        Map<String, Object> softwareProd = new HashMap<>(valid);
        softwareProd.put("trustrail.authorization.signing.provider", "env");
        softwareProd.put("trustrail.authorization.signing-key-pkcs8-base64", privB64);
        softwareProd.put("trustrail.authorization.signing-key-public-x509-base64", pubB64);
        softwareProd.put("trustrail.authorization.require-hardware-backed-signer", "false");
        String swMsg = rootMessage(assertThrows(BeanCreationException.class, () -> startContext(softwareProd)));
        assertTrue(swMsg.contains("hardware-backed"));
        assertTrue(swMsg.contains("must not be 'env'"));

        Map<String, Object> requireHsm = new HashMap<>(softwareProd);
        requireHsm.put("trustrail.authorization.require-hardware-backed-signer", "true");
        assertTrue(rootMessage(assertThrows(BeanCreationException.class, () -> startContext(requireHsm)))
                .contains("hardware-backed"));

        // 8b. allow-private-endpoints=true and require-peer-identity-binding=false MUST fail prod startup.
        Map<String, Object> privateAllowed = new HashMap<>(valid);
        privateAllowed.put("trustrail.gateway.egress.allow-private-endpoints", "true");
        assertTrue(rootMessage(assertThrows(BeanCreationException.class, () -> startContext(privateAllowed)))
                .contains("allow-private-endpoints"));

        Map<String, Object> noIdentityPin = new HashMap<>(valid);
        noIdentityPin.put("trustrail.gateway.push-mtls.require-peer-identity-binding", "false");
        assertTrue(rootMessage(assertThrows(BeanCreationException.class, () -> startContext(noIdentityPin)))
                .contains("require-peer-identity-binding"));

        // 8b2. beneficiary-sync.scheduler-enabled=false MUST fail production startup.
        Map<String, Object> noBenScheduler = new HashMap<>(valid);
        noBenScheduler.put("trustrail.gateway.beneficiary-sync.scheduler-enabled", "false");
        assertTrue(rootMessage(assertThrows(BeanCreationException.class,
                () -> startContextWithSigner(noBenScheduler, hardwareSigner(pubB64))))
                .contains("beneficiary-sync.scheduler-enabled"));

        // 8b3. revocation-heartbeat.scheduler-enabled=false MUST fail production startup (N-01).
        Map<String, Object> noHeartbeat = new HashMap<>(valid);
        noHeartbeat.put("trustrail.gateway.revocation-heartbeat.scheduler-enabled", "false");
        assertTrue(rootMessage(assertThrows(BeanCreationException.class,
                () -> startContextWithSigner(noHeartbeat, hardwareSigner(pubB64))))
                .contains("revocation-heartbeat.scheduler-enabled"));

        // 8b4. Alerts scheduler, AES-256-GCM secret encryption key, and HMAC secret MUST be enforced in prod.
        Map<String, Object> noAlertScheduler = new HashMap<>(valid);
        noAlertScheduler.put("trustrail.alerts.scheduler-enabled", "false");
        assertTrue(rootMessage(assertThrows(BeanCreationException.class,
                () -> startContextWithSigner(noAlertScheduler, hardwareSigner(pubB64))))
                .contains("trustrail.alerts.scheduler-enabled"));

        Map<String, Object> noAlertEncKey = new HashMap<>(valid);
        noAlertEncKey.put("trustrail.alerts.secret-encryption-key-base64", "");
        assertTrue(rootMessage(assertThrows(BeanCreationException.class,
                () -> startContextWithSigner(noAlertEncKey, hardwareSigner(pubB64))))
                .contains("secret-encryption-key-base64"));

        Map<String, Object> unsignedWebhook = new HashMap<>(valid);
        unsignedWebhook.put("trustrail.alerts.webhook-url", "https://alerts.example/hook");
        unsignedWebhook.put("trustrail.alerts.webhook-secret", "");
        assertTrue(rootMessage(assertThrows(BeanCreationException.class,
                () -> startContextWithSigner(unsignedWebhook, hardwareSigner(pubB64))))
                .contains("webhook-secret"));

        // 8c. Tenant KMS isolation mandatory in production unless explicitly opted into shared key.
        Map<String, Object> noIsolation = new HashMap<>(valid);
        noIsolation.put("trustrail.authorization.signing.require-tenant-isolated-keys", "false");
        noIsolation.put("trustrail.authorization.signing.allow-shared-key-in-production", "false");
        assertTrue(rootMessage(assertThrows(BeanCreationException.class,
                () -> startContextWithSigner(noIsolation, hardwareSigner(pubB64))))
                .contains("require-tenant-isolated-keys"));

        Map<String, Object> isolationNoKeys = new HashMap<>(valid);
        isolationNoKeys.put("trustrail.authorization.signing.require-tenant-isolated-keys", "true");
        isolationNoKeys.put("trustrail.authorization.signing.allow-shared-key-in-production", "false");
        assertTrue(rootMessage(assertThrows(BeanCreationException.class,
                () -> startContextWithSigner(isolationNoKeys, hardwareSigner(pubB64))))
                .contains("no dedicated tenant KMS signers"));

        // Explicit shared-key approval allows startup with a hardware-backed signer.
        Map<String, Object> sharedApproved = new HashMap<>(valid);
        sharedApproved.put("trustrail.authorization.signing.require-tenant-isolated-keys", "false");
        sharedApproved.put("trustrail.authorization.signing.allow-shared-key-in-production", "true");
        try (AnnotationConfigApplicationContext ctx = startContextWithSigner(sharedApproved, hardwareSigner(pubB64))) {
            assertTrue(ctx.getBean(DecisionSigner.class).isHardwareBacked());
        }

        // 9. Non-production mode skips enforcement for local dev.
        Map<String, Object> dev = new HashMap<>();
        dev.put("trustrail.production-mode", "false");
        try (AnnotationConfigApplicationContext ctx = startContext(dev)) {
            assertTrue(ctx.getBean(DecisionSigner.class).isEphemeral());
            assertFalse(ctx.getBean(RevocationMtlsSslContextFactory.class).isEnabled());
        }
    }

    private static AnnotationConfigApplicationContext startContext(Map<String, Object> props) {
        AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext();
        ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", props));
        ctx.register(BaseConfig.class, DecisionSigningService.class,
                EndpointSecurityValidator.class,
                RevocationMtlsSslContextFactory.class, GatewayRevocationPushService.class,
                BackendProductionConfigValidator.class);
        ctx.refresh();
        return ctx;
    }

    private static AnnotationConfigApplicationContext startContextWithSigner(
            Map<String, Object> props, DecisionSigner signer) {
        AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext();
        ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", props));
        ctx.registerBean(DecisionSigner.class, () -> signer);
        ctx.register(BaseConfig.class,
                EndpointSecurityValidator.class,
                RevocationMtlsSslContextFactory.class, GatewayRevocationPushService.class,
                BackendProductionConfigValidator.class);
        ctx.refresh();
        return ctx;
    }

    private static DecisionSigner hardwareSigner(String pubB64) {
        return new DecisionSigner() {
            @Override public String keyId() { return "aws-kms-prod-k1"; }
            @Override public String publicKeyX509Base64() { return pubB64; }
            @Override public String sign(byte[] payload) { return "sig"; }
            @Override public boolean verify(byte[] payload, String sig) { return "sig".equals(sig); }
            @Override public boolean isHardwareBacked() { return true; }
            @Override public boolean isEphemeral() { return false; }
        };
    }

    private static Map<String, Object> baseProdProps(Path clientKs, Path trustStore) {
        Map<String, Object> props = new HashMap<>();
        props.put("trustrail.production-mode", "true");
        props.put("trustrail.gateway.push-auth-token", "rev-prod-token-2026");
        props.put("trustrail.gateway.push-mtls.enabled", "true");
        props.put("trustrail.gateway.push-mtls.required", "true");
        props.put("trustrail.gateway.push-mtls.require-peer-identity-binding", "true");
        props.put("trustrail.gateway.egress.allow-private-endpoints", "false");
        props.put("trustrail.gateway.beneficiary-sync.scheduler-enabled", "true");
        props.put("trustrail.gateway.revocation-heartbeat.scheduler-enabled", "true");
        props.put("trustrail.alerts.scheduler-enabled", "true");
        props.put("trustrail.alerts.secret-encryption-key-base64",
                Base64.getEncoder().encodeToString("0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8)));
        props.put("trustrail.gateway.push-mtls.key-store-path", clientKs.toString());
        props.put("trustrail.gateway.push-mtls.key-store-password", PASSWORD);
        props.put("trustrail.gateway.push-mtls.trust-store-path", trustStore.toString());
        props.put("trustrail.gateway.push-mtls.trust-store-password", PASSWORD);
        props.put("trustrail.authorization.signing.provider", "aws-kms");
        props.put("trustrail.authorization.signing-key-id", "aws-kms-prod-k1");
        props.put("trustrail.authorization.require-hardware-backed-signer", "false");
        props.put("trustrail.authorization.signing.require-tenant-isolated-keys", "false");
        props.put("trustrail.authorization.signing.allow-shared-key-in-production", "true");
        return props;
    }

    private static String rootMessage(Throwable t) {
        StringBuilder sb = new StringBuilder();
        Throwable cur = t;
        while (cur != null) {
            if (cur.getMessage() != null) {
                sb.append(cur.getMessage()).append(" | ");
            }
            cur = cur.getCause();
        }
        return sb.toString();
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
                SSLParameters sslParams = getSSLContext().getDefaultSSLParameters();
                sslParams.setNeedClientAuth(true);
                params.setSSLParameters(sslParams);
            }
        });
        server.createContext("/gateway/v1/revocations", exchange -> {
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
