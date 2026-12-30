package com.trustrail.gateway;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.BeanCreationException;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.support.PropertySourcesPlaceholderConfigurer;
import org.springframework.core.env.MapPropertySource;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

/**
 * Verifies Spring production startup enforcement for outbox scheduling,
 * outbound mTLS, non-simulated FinanceConnector, and hardware-backed /
 * non-ephemeral GatewaySigningProvider, plus OutboxScheduler dead-letter alerting.
 */
class GatewayProductionStartupTest {

    @TempDir
    Path tempDir;

    @Configuration
    static class StubOutboxConfig {
        @Bean
        static PropertySourcesPlaceholderConfigurer propertyConfigurer() {
            return new PropertySourcesPlaceholderConfigurer();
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
        com.fasterxml.jackson.databind.ObjectMapper objectMapper() {
            return new com.fasterxml.jackson.databind.ObjectMapper();
        }

        @Bean
        OutboxWorker outboxWorker(ConfirmationOutbox outbox, CloudControlPlaneClient cloud) {
            return new OutboxWorker(outbox, cloud);
        }
    }

    @Configuration
    static class ProductionAdaptersConfig {
        @Bean
        GatewaySigningProvider hardwareBackedSigner() throws Exception {
            KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
            String pub = Base64.getEncoder().encodeToString(pair.getPublic().getEncoded());
            ExternalKmsGatewaySigner signer = new ExternalKmsGatewaySigner("hsm-key-prod-1", pub) {
                @Override
                public String sign(byte[] payload) {
                    try {
                        Signature s = Signature.getInstance("Ed25519");
                        s.initSign(pair.getPrivate());
                        s.update(payload);
                        return Base64.getUrlEncoder().withoutPadding().encodeToString(s.sign());
                    } catch (Exception e) {
                        throw new IllegalStateException(e);
                    }
                }
            };
            signer.verifySelfTest();
            return signer;
        }

        @Bean
        FinanceConnector productionConnector(GatewaySigningProvider signer) {
            return new NonSimulatedTestConnector(signer.publicKeyX509Base64());
        }
    }

    @Configuration
    static class SpoofedSimulatedConnectorConfig {
        @Bean
        FinanceConnector spoofedConnector() {
            return new FinanceConnector() {
                @Override public boolean isSimulated() { return true; }
                @Override public GatewayModels.ExecutionOutcome execute(
                        String jti, String ref, BigDecimal amt, String ccy, String fp, String in, String sig) {
                    return new GatewayModels.ExecutionOutcome("SUCCEEDED", ref, "spoof");
                }
                @Override public String queryStatus(String ref) { return "SUCCEEDED"; }
            };
        }
    }

    private static final class NonSimulatedTestConnector implements FinanceConnector {
        private final String trustedPubKey;

        NonSimulatedTestConnector(String trustedPubKey) {
            this.trustedPubKey = trustedPubKey;
        }

        @Override
        public GatewayModels.ExecutionOutcome execute(
                String jti, String idempotencyReference, BigDecimal amount,
                String currency, String beneficiaryFingerprint, String coSignInput, String localCoSignature) {
            if (coSignInput == null || localCoSignature == null
                    || !GatewaySigner.verifyEd25519(
                            trustedPubKey, coSignInput.getBytes(StandardCharsets.UTF_8), localCoSignature)) {
                throw new SecurityException("Invalid customer co-signature");
            }
            return new GatewayModels.ExecutionOutcome("SUCCEEDED", idempotencyReference, "ok");
        }

        @Override
        public String queryStatus(String executionReference) {
            return "UNKNOWN";
        }
    }

    @Test
    void productionStartupFailsWhenSchedulerOrOutboundMtlsDisabledOrInvalidAndSucceedsWhenValid() throws Exception {
        Path caKs = tempDir.resolve("ca.p12");
        Path caCert = tempDir.resolve("ca.cer");
        Path trustStore = tempDir.resolve("trust.p12");
        Path clientKs = tempDir.resolve("client.p12");
        Path expiredKs = tempDir.resolve("expired.p12");

        MtlsSslContextFactoryTest.createCa(caKs, caCert, "CN=TrustRail-Startup-CA");
        MtlsSslContextFactoryTest.createTrustStore(trustStore, "ca", caCert);
        MtlsSslContextFactoryTest.createSignedCert(caKs, caCert, clientKs, "gw", "CN=gw-prod", null, "30", null);
        MtlsSslContextFactoryTest.createSignedCert(caKs, caCert, expiredKs, "gw", "CN=gw-exp", null, "1", "2020/01/01 00:00:00");

        String pw = "changeit-test-2026";
        Map<String, Object> validProps = baseValidProdProps(clientKs, trustStore, pw);

        // 1. Valid production config starts cleanly with non-simulated connector & HSM signer.
        try (AnnotationConfigApplicationContext ctx = startContext(validProps, ProductionAdaptersConfig.class)) {
            assertTrue(ctx.containsBean("outboxScheduler"));
            assertTrue(ctx.getBean(MtlsSslContextFactory.class).isEnabled());
            assertFalse(ctx.getBean(FinanceConnector.class).isSimulated());
            assertTrue(ctx.getBean(GatewaySigningProvider.class).isHardwareBacked());
        }

        // 2. Production startup MUST fail if outbox scheduler is disabled.
        Map<String, Object> noScheduler = new HashMap<>(validProps);
        noScheduler.put("trustrail.gateway.outbox.scheduler-enabled", "false");
        assertTrue(rootMessage(assertThrows(BeanCreationException.class,
                () -> startContext(noScheduler, ProductionAdaptersConfig.class))).contains("scheduler-enabled"));

        // 3. Production startup MUST fail if outbound mTLS is disabled.
        Map<String, Object> noMtls = new HashMap<>(validProps);
        noMtls.put("trustrail.gateway.mtls.enabled", "false");
        assertTrue(rootMessage(assertThrows(BeanCreationException.class,
                () -> startContext(noMtls, ProductionAdaptersConfig.class))).contains("mtls.enabled"));

        // 4. Production startup MUST fail if client keystore is missing or expired.
        Map<String, Object> missingKs = new HashMap<>(validProps);
        missingKs.put("trustrail.gateway.mtls.key-store-path", tempDir.resolve("missing.p12").toString());
        assertThrows(BeanCreationException.class, () -> startContext(missingKs, ProductionAdaptersConfig.class));

        Map<String, Object> expired = new HashMap<>(validProps);
        expired.put("trustrail.gateway.mtls.key-store-path", expiredKs.toString());
        assertThrows(BeanCreationException.class, () -> startContext(expired, ProductionAdaptersConfig.class));

        // 5. Production startup MUST fail if OAuth2 client_credentials are missing or non-HTTPS (N-02).
        Map<String, Object> noOAuth = new HashMap<>(validProps);
        noOAuth.put("trustrail.gateway.cloud-oauth-token-url", "");
        assertTrue(rootMessage(assertThrows(BeanCreationException.class,
                () -> startContext(noOAuth, ProductionAdaptersConfig.class))).contains("OAuth2"));

        Map<String, Object> httpOAuth = new HashMap<>(validProps);
        httpOAuth.put("trustrail.gateway.cloud-oauth-token-url", "http://auth.trustrail.example/token");
        assertTrue(rootMessage(assertThrows(BeanCreationException.class,
                () -> startContext(httpOAuth, ProductionAdaptersConfig.class))).contains("OAuth2"));
    }

    @Test
    void productionStartupRejectsMockSimulatedMissingConnectorsAndUnsafeSigners() throws Exception {
        Path caKs = tempDir.resolve("ca2.p12");
        Path caCert = tempDir.resolve("ca2.cer");
        Path trustStore = tempDir.resolve("trust2.p12");
        Path clientKs = tempDir.resolve("client2.p12");
        MtlsSslContextFactoryTest.createCa(caKs, caCert, "CN=TrustRail-Phase1-CA");
        MtlsSslContextFactoryTest.createTrustStore(trustStore, "ca", caCert);
        MtlsSslContextFactoryTest.createSignedCert(caKs, caCert, clientKs, "gw", "CN=gw-p1", null, "30", null);
        String pw = "changeit-test-2026";
        Map<String, Object> validProps = baseValidProdProps(clientKs, trustStore, pw);

        // 1. MockFinanceConnector bean MUST fail production startup.
        Map<String, Object> mockMode = new HashMap<>(validProps);
        mockMode.put("trustrail.gateway.finance-connector.mode", "mock");
        mockMode.put("trustrail.gateway.signing.provider", "env");
        mockMode.put("trustrail.gateway.allow-ephemeral-signing-key", "true");
        assertTrue(rootMessage(assertThrows(BeanCreationException.class,
                () -> startContext(mockMode, GatewaySigner.class, MockFinanceConnector.class)))
                .contains("MockFinanceConnector"));

        // 2. Spoofed connector returning isSimulated()=true MUST fail production startup.
        Map<String, Object> spoofMode = new HashMap<>(validProps);
        assertTrue(rootMessage(assertThrows(BeanCreationException.class,
                () -> startContext(spoofMode, SpoofedSimulatedConnectorConfig.class)))
                .contains("simulated"));

        // 3. Missing FinanceConnector bean MUST fail production startup.
        assertTrue(rootMessage(assertThrows(BeanCreationException.class,
                () -> startContext(validProps)))
                .contains("FinanceConnector"));

        // 4. finance-connector.mode=mock even with a non-simulated connector MUST fail startup.
        Map<String, Object> badConnectorMode = new HashMap<>(validProps);
        badConnectorMode.put("trustrail.gateway.finance-connector.mode", "mock");
        assertTrue(rootMessage(assertThrows(BeanCreationException.class,
                () -> startContext(badConnectorMode, ProductionAdaptersConfig.class)))
                .contains("finance-connector.mode"));

        // 5. Ephemeral software signer MUST fail production startup.
        Map<String, Object> envEphemeral = new HashMap<>(validProps);
        envEphemeral.put("trustrail.gateway.signing.provider", "env");
        envEphemeral.put("trustrail.gateway.signing.require-hardware-backed", "false");
        envEphemeral.put("trustrail.gateway.allow-ephemeral-signing-key", "true");
        assertTrue(rootMessage(assertThrows(BeanCreationException.class,
                () -> startContext(envEphemeral, GatewaySigner.class)))
                .contains("ephemeral"));

        // 6. Software GatewaySigner MUST fail production startup EVEN when require-hardware-backed=false.
        KeyPair kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        KeyPair other = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        String privB64 = Base64.getEncoder().encodeToString(kp.getPrivate().getEncoded());
        String pubB64 = Base64.getEncoder().encodeToString(kp.getPublic().getEncoded());
        String wrongPubB64 = Base64.getEncoder().encodeToString(other.getPublic().getEncoded());

        Map<String, Object> softwareFlagFalse = new HashMap<>(validProps);
        softwareFlagFalse.put("trustrail.gateway.signing.provider", "env");
        softwareFlagFalse.put("trustrail.gateway.signing.require-hardware-backed", "false");
        softwareFlagFalse.put("trustrail.gateway.local-signing-key-pkcs8-base64", privB64);
        softwareFlagFalse.put("trustrail.gateway.local-signing-key-public-x509-base64", pubB64);
        String swMsg = rootMessage(assertThrows(BeanCreationException.class,
                () -> startContext(softwareFlagFalse, GatewaySigner.class)));
        assertTrue(swMsg.contains("hardware-backed"));
        assertTrue(swMsg.contains("must not be 'env'"));

        Map<String, Object> softwareWithHsmReq = new HashMap<>(softwareFlagFalse);
        softwareWithHsmReq.put("trustrail.gateway.signing.require-hardware-backed", "true");
        assertTrue(rootMessage(assertThrows(BeanCreationException.class,
                () -> startContext(softwareWithHsmReq, GatewaySigner.class)))
                .contains("hardware-backed"));

        // 7. Mismatched Ed25519 key pair in GatewaySigner MUST fail initialization.
        assertThrows(IllegalArgumentException.class,
                () -> new GatewaySigner(privB64, wrongPubB64, "gw-k1", false));

        // 8. ExternalKmsGatewaySigner.verifySelfTest() fails on bad remote signature.
        ExternalKmsGatewaySigner brokenHsm = new ExternalKmsGatewaySigner("broken-hsm-1", pubB64) {
            @Override public String sign(byte[] payload) {
                return Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[64]);
            }
        };
        assertThrows(IllegalStateException.class, brokenHsm::verifySelfTest);

        // 9. Production connector contract rejects missing/forged co-signature.
        NonSimulatedTestConnector connector = new NonSimulatedTestConnector(pubB64);
        assertThrows(SecurityException.class, () -> connector.execute(
                "jti-1", "TR-1", new BigDecimal("10.00"), "USD", "fp-1", "payload", "forged-sig"));
    }

    @Test
    void outboxSchedulerEmitsCriticalErrorAlertOnDeadLetterRecords() {
        InMemoryConfirmationOutbox outbox = new InMemoryConfirmationOutbox();
        outbox.enqueue("dlq-1", "dec-1", "TR-1", "SUCCEEDED");
        CloudControlPlaneClient down = new CloudControlPlaneClient() {
            @Override public boolean isEnabled() { return true; }
            @Override public void consume(String t, String h, String g, String k) { }
            @Override public void confirm(String d, String r, String s, String k) {
                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Cloud down");
            }
        };
        OutboxWorker worker = new OutboxWorker(outbox, down);
        Instant t = Instant.now();
        for (int i = 0; i < 10; i++) {
            worker.runOnce(10, t.plusSeconds(i * 3600L), 1);
        }
        assertEquals(1L, outbox.countDeadLetter());

        Logger logger = (Logger) LoggerFactory.getLogger(OutboxScheduler.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            OutboxScheduler scheduler = new OutboxScheduler(worker, outbox, 10);
            scheduler.tick();
            assertFalse(appender.list.isEmpty());
            assertTrue(appender.list.stream().anyMatch(e ->
                    e.getLevel() == Level.ERROR
                            && e.getFormattedMessage().contains("CRITICAL")
                            && e.getFormattedMessage().contains("DEAD_LETTER")
                            && e.getFormattedMessage().contains("1")));
        } finally {
            logger.detachAppender(appender);
        }
    }

    private static AnnotationConfigApplicationContext startContext(Map<String, Object> props, Class<?>... extra) {
        AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext();
        ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", props));
        ctx.register(StubOutboxConfig.class, MtlsSslContextFactory.class,
                DeadLetterAlertDispatcher.class,
                GatewayProductionConfigValidator.class, OutboxScheduler.class);
        if (extra != null && extra.length > 0) {
            ctx.register(extra);
        }
        ctx.refresh();
        return ctx;
    }

    private static Map<String, Object> baseValidProdProps(Path clientKs, Path trustStore, String pw) {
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
        props.put("trustrail.gateway.cloud-public-key-x509-base64", "pubkey-base64");
        props.put("trustrail.gateway.expected-issuer", "trustrail-prod");
        props.put("trustrail.gateway.expected-tenant-id", "tenant-prod");
        props.put("trustrail.gateway.auth-token", "exec-secret-1");
        props.put("trustrail.gateway.revocation-auth-token", "rev-secret-2");
        props.put("trustrail.gateway.max-revocation-staleness-seconds", "30");
        props.put("server.ssl.enabled", "true");
        props.put("server.ssl.client-auth", "need");
        props.put("trustrail.gateway.outbox.scheduler-enabled", "true");
        props.put("trustrail.gateway.mtls.enabled", "true");
        props.put("trustrail.gateway.mtls.key-store-path", clientKs.toString());
        props.put("trustrail.gateway.mtls.key-store-password", pw);
        props.put("trustrail.gateway.mtls.trust-store-path", trustStore.toString());
        props.put("trustrail.gateway.mtls.trust-store-password", pw);
        props.put("trustrail.gateway.finance-connector.mode", "production");
        props.put("trustrail.gateway.signing.provider", "hsm");
        props.put("trustrail.gateway.signing.require-hardware-backed", "true");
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
}
