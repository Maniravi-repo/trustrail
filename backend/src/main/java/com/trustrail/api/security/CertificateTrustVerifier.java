package com.trustrail.api.security;

import java.io.InputStream;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.security.auth.x500.X500Principal;

/**
 * Handshake-time X.509 revocation (local CRL + fingerprint/serial denylist)
 * and strict SAN-to-gatewayId identity binding verifier. Runs inside the TLS
 * trust manager so unauthorized or revoked peer certificates abort the
 * handshake before any HTTP secret or payload is sent.
 */
public final class CertificateTrustVerifier {

    public static final String GATEWAY_URI_PREFIX = "urn:trustrail:gateway:";

    private final Path crlPath;
    private final Set<String> revokedIds;
    private volatile CachedCrls cachedCrls;

    public CertificateTrustVerifier(String crlPathCsv, String revokedFingerprintsCsv) {
        this.crlPath = (crlPathCsv == null || crlPathCsv.isBlank()) ? null : Path.of(crlPathCsv.trim());
        this.revokedIds = parseNormalizedSet(revokedFingerprintsCsv);
        if (this.crlPath != null) {
            reloadCrls();
        }
    }

    public synchronized void reloadCrls() {
        if (crlPath == null) {
            return;
        }
        try {
            if (!Files.isRegularFile(crlPath) || !Files.isReadable(crlPath)) {
                throw new IllegalStateException("Configured CRL file is missing or unreadable: " + crlPath);
            }
            long mtime = Files.getLastModifiedTime(crlPath).toMillis();
            long size = Files.size(crlPath);
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            List<X509CRL> crls = new ArrayList<>();
            try (InputStream in = Files.newInputStream(crlPath)) {
                Collection<? extends java.security.cert.CRL> parsed = cf.generateCRLs(in);
                for (java.security.cert.CRL crl : parsed) {
                    if (crl instanceof X509CRL x509Crl) {
                        crls.add(x509Crl);
                    }
                }
            }
            if (crls.isEmpty()) {
                throw new IllegalStateException("Configured CRL file contains no X.509 CRL entries: " + crlPath);
            }
            this.cachedCrls = new CachedCrls(List.copyOf(crls), mtime, size);
        } catch (IllegalStateException exception) {
            throw exception;
        } catch (Exception exception) {
            throw new IllegalStateException("Failed to load CRL file (failing closed): " + crlPath, exception);
        }
    }

    private List<X509CRL> currentCrls() {
        if (crlPath == null) {
            return List.of();
        }
        CachedCrls current = cachedCrls;
        if (current == null || crlChanged(current)) {
            reloadCrls();
            current = cachedCrls;
        }
        return current == null ? List.of() : current.crls();
    }

    private boolean crlChanged(CachedCrls current) {
        try {
            return Files.getLastModifiedTime(crlPath).toMillis() != current.mtime()
                    || Files.size(crlPath) != current.size();
        } catch (Exception exception) {
            return true;
        }
    }

    public void checkNotRevoked(X509Certificate cert) throws CertificateException {
        try {
            String serialHex = normalizeHex(cert.getSerialNumber().toString(16));
            String sha256Hex = normalizeHex(HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(cert.getEncoded())));
            if (revokedIds.contains(serialHex) || revokedIds.contains(sha256Hex)) {
                throw new CertificateException("Certificate is revoked by denylist (serial=" + serialHex + ")");
            }
            for (X509CRL crl : currentCrls()) {
                if (crl.isRevoked(cert)) {
                    throw new CertificateException("Certificate is revoked by CRL (serial=" + serialHex + ")");
                }
            }
        } catch (CertificateException exception) {
            throw exception;
        } catch (Exception exception) {
            throw new CertificateException("Certificate revocation check failed (failing closed)", exception);
        }
    }

    public static boolean matchesIdentity(X509Certificate cert, String expectedIdentity) {
        if (expectedIdentity == null || expectedIdentity.isBlank()) {
            return false;
        }
        String expected = expectedIdentity.trim().toLowerCase(Locale.ROOT);
        String expectedUri = GATEWAY_URI_PREFIX + expected;
        boolean hasDnsOrUriSan = false;
        try {
            Collection<List<?>> sans = cert.getSubjectAlternativeNames();
            if (sans != null) {
                for (List<?> san : sans) {
                    if (san.size() < 2 || !(san.get(0) instanceof Integer type) || !(san.get(1) instanceof String val)) {
                        continue;
                    }
                    String normalized = val.trim().toLowerCase(Locale.ROOT);
                    if (type == 2) { // dNSName
                        hasDnsOrUriSan = true;
                        if (normalized.equals(expected)) {
                            return true;
                        }
                    } else if (type == 6) { // uniformResourceIdentifier
                        hasDnsOrUriSan = true;
                        if (normalized.equals(expected) || normalized.equals(expectedUri)) {
                            return true;
                        }
                    }
                }
            }
        } catch (Exception exception) {
            return false;
        }
        if (hasDnsOrUriSan) {
            return false;
        }
        // RFC 6125 fallback: inspect CN only when no DNS/URI SANs exist on the certificate.
        String cn = extractCommonName(cert.getSubjectX500Principal());
        return cn != null && cn.equals(expected);
    }

    public X509ExtendedTrustManager wrap(
            X509ExtendedTrustManager delegate, String expectedIdentity, boolean requireIdentityBinding) {
        return new X509ExtendedTrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
                delegate.checkClientTrusted(chain, authType, socket);
                verifyChain(chain, expectedIdentity, requireIdentityBinding);
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
                delegate.checkServerTrusted(chain, authType, socket);
                verifyChain(chain, expectedIdentity, requireIdentityBinding);
            }

            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
                delegate.checkClientTrusted(chain, authType, engine);
                verifyChain(chain, expectedIdentity, requireIdentityBinding);
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
                delegate.checkServerTrusted(chain, authType, engine);
                verifyChain(chain, expectedIdentity, requireIdentityBinding);
            }

            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                delegate.checkClientTrusted(chain, authType);
                verifyChain(chain, expectedIdentity, requireIdentityBinding);
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                delegate.checkServerTrusted(chain, authType);
                verifyChain(chain, expectedIdentity, requireIdentityBinding);
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return delegate.getAcceptedIssuers();
            }
        };
    }

    private void verifyChain(X509Certificate[] chain, String expectedIdentity, boolean requireIdentityBinding)
            throws CertificateException {
        if (chain == null || chain.length == 0) {
            throw new CertificateException("Empty peer certificate chain");
        }
        for (X509Certificate cert : chain) {
            checkNotRevoked(cert);
        }
        if (requireIdentityBinding && !matchesIdentity(chain[0], expectedIdentity)) {
            throw new CertificateException(
                    "Peer certificate SAN/CN does not match expected gateway identity: " + expectedIdentity);
        }
    }

    private static String extractCommonName(X500Principal principal) {
        if (principal == null) {
            return null;
        }
        String rfc2253 = principal.getName(X500Principal.RFC2253);
        for (String part : rfc2253.split(",")) {
            String trimmed = part.trim();
            if (trimmed.regionMatches(true, 0, "CN=", 0, 3)) {
                return trimmed.substring(3).trim().toLowerCase(Locale.ROOT);
            }
        }
        return null;
    }

    private static Set<String> parseNormalizedSet(String csv) {
        if (csv == null || csv.isBlank()) {
            return Set.of();
        }
        return Arrays.stream(csv.split(","))
                .map(CertificateTrustVerifier::normalizeHex)
                .filter(s -> !s.isBlank())
                .collect(Collectors.toUnmodifiableSet());
    }

    private static String normalizeHex(String raw) {
        if (raw == null) {
            return "";
        }
        return raw.replace(":", "").replace(" ", "").trim().toLowerCase(Locale.ROOT);
    }

    private record CachedCrls(List<X509CRL> crls, long mtime, long size) { }
}
