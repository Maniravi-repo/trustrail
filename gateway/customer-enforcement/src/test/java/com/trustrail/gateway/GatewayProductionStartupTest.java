package com.trustrail.gateway;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.time.Instant;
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
 * Verifies Spring production startup enforcement for outbox scheduling and
 * outbound mTLS, plus OutboxScheduler dead-letter alerting.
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
        OutboxWorker outboxWorker(ConfirmationOutbox outbox, CloudControlPlaneClient cloud) {
            return new OutboxWorker(outbox, cloud);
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

        // 1. Valid production config starts cleanly and registers OutboxScheduler.
        try (AnnotationConfigApplicationContext ctx = startContext(validProps)) {
            assertTrue(ctx.containsBean("outboxScheduler"));
            assertTrue(ctx.getBean(MtlsSslContextFactory.class).isEnabled());
        }

        // 2. Production startup MUST fail if outbox scheduler is disabled.
        Map<String, Object> noScheduler = new HashMap<>(validProps);
        noScheduler.put("trustrail.gateway.outbox.scheduler-enabled", "false");
        BeanCreationException schedEx = assertThrows(BeanCreationException.class, () -> startContext(noScheduler));
        assertTrue(rootMessage(schedEx).contains("scheduler-enabled"));

        // 3. Production startup MUST fail if outbound mTLS is disabled.
        Map<String, Object> noMtls = new HashMap<>(validProps);
        noMtls.put("trustrail.gateway.mtls.enabled", "false");
        BeanCreationException mtlsEx = assertThrows(BeanCreationException.class, () -> startContext(noMtls));
        assertTrue(rootMessage(mtlsEx).contains("mtls.enabled"));

        // 4. Production startup MUST fail if client keystore is missing.
        Map<String, Object> missingKs = new HashMap<>(validProps);
        missingKs.put("trustrail.gateway.mtls.key-store-path", tempDir.resolve("missing.p12").toString());
        assertThrows(BeanCreationException.class, () -> startContext(missingKs));

        // 5. Production startup MUST fail if client certificate is expired.
        Map<String, Object> expired = new HashMap<>(validProps);
        expired.put("trustrail.gateway.mtls.key-store-path", expiredKs.toString());
        assertThrows(BeanCreationException.class, () -> startContext(expired));
    }

    @Test
    void outboxSchedulerEmitsCriticalErrorAlertOnDeadLetterRecords() {
        InMemoryConfirmationOutbox outbox = new InMemoryConfirmationOutbox();
        outbox.enqueue("dlq-1", "dec-1", "TR-1", "SUCCEEDED");
        // Exhaust default max attempts (10) against a permanently failing cloud.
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

    private static AnnotationConfigApplicationContext startContext(Map<String, Object> props) {
        AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext();
        ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", props));
        ctx.register(StubOutboxConfig.class, MtlsSslContextFactory.class,
                GatewayProductionConfigValidator.class, OutboxScheduler.class);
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
