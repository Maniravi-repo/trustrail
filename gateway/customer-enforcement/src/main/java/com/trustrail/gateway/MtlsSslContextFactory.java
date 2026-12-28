package com.trustrail.gateway;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Collections;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Outbound mTLS {@link SSLContext} factory with X.509 certificate validity
 * checking and zero-downtime hot reload/rotation when PKCS#12 keystore or
 * truststore files change on disk. Fails closed if configured paths are missing,
 * expired, or unreadable.
 */
@Component
public class MtlsSslContextFactory {

    private final Path keyStorePath;
    private final char[] keyStorePassword;
    private final Path trustStorePath;
    private final char[] trustStorePassword;
    private final boolean enabled;
    private final AtomicReference<CachedContext> cached = new AtomicReference<>();

    public MtlsSslContextFactory(
            @Value("${trustrail.gateway.mtls.enabled:false}") boolean enabled,
            @Value("${trustrail.gateway.mtls.key-store-path:}") String keyStorePath,
            @Value("${trustrail.gateway.mtls.key-store-password:}") String keyStorePassword,
            @Value("${trustrail.gateway.mtls.trust-store-path:}") String trustStorePath,
            @Value("${trustrail.gateway.mtls.trust-store-password:}") String trustStorePassword) {
        this.enabled = enabled;
        this.keyStorePath = blankToNull(keyStorePath);
        this.keyStorePassword = (keyStorePassword == null ? "" : keyStorePassword).toCharArray();
        this.trustStorePath = blankToNull(trustStorePath);
        this.trustStorePassword = (trustStorePassword == null ? "" : trustStorePassword).toCharArray();
        if (enabled) {
            if (this.keyStorePath == null || this.trustStorePath == null) {
                throw new IllegalStateException(
                        "Outbound mTLS is enabled but key-store-path or trust-store-path is missing (failing closed)");
            }
            reload();
        }
    }

    public boolean isEnabled() {
        return enabled;
    }

    /**
     * Returns the active mTLS {@link SSLContext}, transparently reloading if
     * either PKCS#12 file has been rotated (mtime changed) on disk.
     */
    public SSLContext currentContext() {
        if (!enabled) {
            return null;
        }
        CachedContext current = cached.get();
        if (current == null || filesChanged(current)) {
            return reload();
        }
        return current.sslContext();
    }

    public synchronized SSLContext reload() {
        if (!enabled) {
            return null;
        }
        try {
            long ksMtime = Files.getLastModifiedTime(keyStorePath).toMillis();
            long tsMtime = Files.getLastModifiedTime(trustStorePath).toMillis();
            KeyStore keyStore = loadPkcs12(keyStorePath, keyStorePassword);
            KeyStore trustStore = loadPkcs12(trustStorePath, trustStorePassword);

            validateCertificates(keyStore, "client keystore");
            validateCertificates(trustStore, "CA truststore");

            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(keyStore, keyStorePassword);
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(trustStore);

            SSLContext ctx = SSLContext.getInstance("TLSv1.3");
            ctx.init(kmf.getKeyManagers(), tmf.getTrustManagers(), new SecureRandom());
            cached.set(new CachedContext(ctx, ksMtime, tsMtime));
            return ctx;
        } catch (IllegalStateException exception) {
            throw exception;
        } catch (Exception exception) {
            throw new IllegalStateException("Failed to load outbound mTLS SSLContext (failing closed)", exception);
        }
    }

    private boolean filesChanged(CachedContext current) {
        try {
            return Files.getLastModifiedTime(keyStorePath).toMillis() != current.keyStoreMtime()
                    || Files.getLastModifiedTime(trustStorePath).toMillis() != current.trustStoreMtime();
        } catch (Exception exception) {
            return true;
        }
    }

    private static KeyStore loadPkcs12(Path path, char[] password) throws Exception {
        if (!Files.isReadable(path)) {
            throw new IllegalStateException("PKCS#12 store is missing or unreadable: " + path);
        }
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(path)) {
            ks.load(in, password);
        }
        return ks;
    }

    private static void validateCertificates(KeyStore store, String label) throws Exception {
        int checked = 0;
        Instant now = Instant.now();
        for (String alias : Collections.list(store.aliases())) {
            Certificate cert = store.getCertificate(alias);
            if (cert instanceof X509Certificate x509) {
                if (now.isBefore(x509.getNotBefore().toInstant())
                        || now.isAfter(x509.getNotAfter().toInstant())) {
                    throw new IllegalStateException(
                            "Expired or not-yet-valid X.509 certificate in " + label + " (alias=" + alias + ")");
                }
                checked++;
            }
        }
        if (checked == 0) {
            throw new IllegalStateException("No X.509 certificates found in " + label);
        }
    }

    private static Path blankToNull(String value) {
        return (value == null || value.isBlank()) ? null : Path.of(value.trim());
    }

    private record CachedContext(SSLContext sslContext, long keyStoreMtime, long trustStoreMtime) { }
}
