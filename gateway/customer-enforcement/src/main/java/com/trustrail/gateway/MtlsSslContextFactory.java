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
import java.util.Date;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedTrustManager;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Outbound mTLS {@link SSLContext} factory with X.509 certificate validity
 * checking, local CRL / fingerprint-denylist revocation verification, optional
 * SAN/CN pinning for the TrustRail Cloud peer certificate, and zero-downtime
 * hot reload/rotation when PKCS#12 files change on disk.
 */
@Component
public class MtlsSslContextFactory {

    private final Path keyStorePath;
    private final char[] keyStorePassword;
    private final Path trustStorePath;
    private final char[] trustStorePassword;
    private final String expectedCloudPeerIdentity;
    private final CertificateTrustVerifier trustVerifier;
    private final boolean enabled;
    private final AtomicReference<CachedContext> cached = new AtomicReference<>();

    public MtlsSslContextFactory(
            boolean enabled,
            String keyStorePath,
            String keyStorePassword,
            String trustStorePath,
            String trustStorePassword) {
        this(enabled, keyStorePath, keyStorePassword, trustStorePath, trustStorePassword, "", "", "");
    }

    @Autowired
    public MtlsSslContextFactory(
            @Value("${trustrail.gateway.mtls.enabled:false}") boolean enabled,
            @Value("${trustrail.gateway.mtls.key-store-path:}") String keyStorePath,
            @Value("${trustrail.gateway.mtls.key-store-password:}") String keyStorePassword,
            @Value("${trustrail.gateway.mtls.trust-store-path:}") String trustStorePath,
            @Value("${trustrail.gateway.mtls.trust-store-password:}") String trustStorePassword,
            @Value("${trustrail.gateway.mtls.crl-path:}") String crlPath,
            @Value("${trustrail.gateway.mtls.revoked-fingerprints:}") String revokedFingerprints,
            @Value("${trustrail.gateway.mtls.expected-cloud-peer-identity:}") String expectedCloudPeerIdentity) {
        this.enabled = enabled;
        this.keyStorePath = blankToNull(keyStorePath);
        this.keyStorePassword = (keyStorePassword == null ? "" : keyStorePassword).toCharArray();
        this.trustStorePath = blankToNull(trustStorePath);
        this.trustStorePassword = (trustStorePassword == null ? "" : trustStorePassword).toCharArray();
        this.expectedCloudPeerIdentity = expectedCloudPeerIdentity == null ? "" : expectedCloudPeerIdentity.trim();
        this.trustVerifier = new CertificateTrustVerifier(crlPath, revokedFingerprints);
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
            if (!Files.isRegularFile(keyStorePath) || !Files.isReadable(keyStorePath)) {
                throw new IllegalStateException("Client keystore is missing or unreadable: " + keyStorePath);
            }
            if (!Files.isRegularFile(trustStorePath) || !Files.isReadable(trustStorePath)) {
                throw new IllegalStateException("CA truststore is missing or unreadable: " + trustStorePath);
            }
            trustVerifier.reloadCrls();
            long ksMtime = Files.getLastModifiedTime(keyStorePath).toMillis();
            long ksSize = Files.size(keyStorePath);
            long tsMtime = Files.getLastModifiedTime(trustStorePath).toMillis();
            long tsSize = Files.size(trustStorePath);
            KeyStore keyStore = loadPkcs12(keyStorePath, keyStorePassword);
            KeyStore trustStore = loadPkcs12(trustStorePath, trustStorePassword);

            validateCertificates(keyStore, "client keystore", true);
            validateCertificates(trustStore, "CA truststore", false);

            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(keyStore, keyStorePassword);
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(trustStore);
            X509ExtendedTrustManager baseTm = extractExtendedTrustManager(tmf);
            TrustManager wrappedTm = trustVerifier.wrap(baseTm, expectedCloudPeerIdentity);

            SSLContext ctx = SSLContext.getInstance("TLSv1.3");
            ctx.init(kmf.getKeyManagers(), new TrustManager[] { wrappedTm }, new SecureRandom());
            cached.set(new CachedContext(ctx, ksMtime, ksSize, tsMtime, tsSize));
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
                    || Files.size(keyStorePath) != current.keyStoreSize()
                    || Files.getLastModifiedTime(trustStorePath).toMillis() != current.trustStoreMtime()
                    || Files.size(trustStorePath) != current.trustStoreSize();
        } catch (Exception exception) {
            return true;
        }
    }

    private static X509ExtendedTrustManager extractExtendedTrustManager(TrustManagerFactory tmf) {
        for (TrustManager tm : tmf.getTrustManagers()) {
            if (tm instanceof X509ExtendedTrustManager ext) {
                return ext;
            }
        }
        throw new IllegalStateException("No X509ExtendedTrustManager available in TrustManagerFactory");
    }

    private static KeyStore loadPkcs12(Path path, char[] password) throws Exception {
        if (!Files.isRegularFile(path) || !Files.isReadable(path)) {
            throw new IllegalStateException("PKCS#12 store is missing or unreadable: " + path);
        }
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(path)) {
            ks.load(in, password);
        }
        return ks;
    }

    private void validateCertificates(KeyStore store, String label, boolean requirePrivateKeyEntry) throws Exception {
        int checked = 0;
        int keyEntries = 0;
        Date now = Date.from(Instant.now());
        for (String alias : Collections.list(store.aliases())) {
            if (store.isKeyEntry(alias)) {
                keyEntries++;
            }
            Certificate cert = store.getCertificate(alias);
            if (cert instanceof X509Certificate x509) {
                try {
                    x509.checkValidity(now);
                    trustVerifier.checkNotRevoked(x509);
                } catch (Exception exception) {
                    throw new IllegalStateException(
                            "Invalid, expired, or revoked X.509 certificate in " + label + " (alias=" + alias + ")",
                            exception);
                }
                checked++;
            }
            Certificate[] chain = store.getCertificateChain(alias);
            if (chain != null) {
                for (Certificate chainCert : chain) {
                    if (chainCert instanceof X509Certificate x509Chain) {
                        try {
                            x509Chain.checkValidity(now);
                            trustVerifier.checkNotRevoked(x509Chain);
                        } catch (Exception exception) {
                            throw new IllegalStateException(
                                    "Invalid, expired, or revoked X.509 chain certificate in " + label + " (alias=" + alias + ")",
                                    exception);
                        }
                    }
                }
            }
        }
        if (checked == 0) {
            throw new IllegalStateException("No X.509 certificates found in " + label);
        }
        if (requirePrivateKeyEntry && keyEntries == 0) {
            throw new IllegalStateException("No private key entry found in " + label);
        }
    }

    private static Path blankToNull(String value) {
        return (value == null || value.isBlank()) ? null : Path.of(value.trim());
    }

    private record CachedContext(
            SSLContext sslContext,
            long keyStoreMtime,
            long keyStoreSize,
            long trustStoreMtime,
            long trustStoreSize) { }
}
