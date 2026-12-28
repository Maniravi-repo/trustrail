package com.trustrail.api.security;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * SSRF-resistant outbound endpoint validator shared by gateway registration and
 * revocation push delivery. Enforces:
 * <ul>
 *   <li>HTTPS scheme only, non-blank host, no userInfo, no fragment</li>
 *   <li>Optional exact/suffix host allowlist ({@code allowed-hosts})</li>
 *   <li>Blocks loopback, private RFC 1918, link-local/cloud-metadata
 *       (169.254.0.0/16, fe80::/10), CGNAT (100.64.0.0/10), IPv6 ULA (fc00::/7),
 *       unspecified, multicast, and *.local/*.internal hosts across ALL resolved
 *       DNS addresses unless {@code allow-private-endpoints=true}</li>
 * </ul>
 */
@Component
public class EndpointSecurityValidator {

    @FunctionalInterface
    interface DnsResolver {
        InetAddress[] resolve(String host) throws UnknownHostException;
    }

    private final boolean allowPrivateEndpoints;
    private final Set<String> allowedHosts;
    private final DnsResolver dnsResolver;

    @Autowired
    public EndpointSecurityValidator(
            @Value("${trustrail.gateway.egress.allow-private-endpoints:false}") boolean allowPrivateEndpoints,
            @Value("${trustrail.gateway.egress.allowed-hosts:}") String allowedHostsCsv) {
        this(allowPrivateEndpoints, allowedHostsCsv, InetAddress::getAllByName);
    }

    EndpointSecurityValidator(boolean allowPrivateEndpoints, String allowedHostsCsv, DnsResolver dnsResolver) {
        this.allowPrivateEndpoints = allowPrivateEndpoints;
        this.allowedHosts = parseCsv(allowedHostsCsv);
        this.dnsResolver = dnsResolver == null ? InetAddress::getAllByName : dnsResolver;
    }

    public boolean isAllowPrivateEndpoints() {
        return allowPrivateEndpoints;
    }

    public URI validateAndNormalize(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            throw new IllegalArgumentException("Endpoint URL must not be blank");
        }
        String trimmed = rawUrl.trim().replaceAll("/+$", "");
        URI uri;
        try {
            uri = URI.create(trimmed);
        } catch (IllegalArgumentException exception) {
            throw new IllegalArgumentException("Endpoint URL is not a valid URI", exception);
        }
        if (uri.getScheme() == null || !"https".equalsIgnoreCase(uri.getScheme())) {
            throw new IllegalArgumentException("Endpoint URL must use https://");
        }
        if (uri.getRawUserInfo() != null) {
            throw new IllegalArgumentException("Endpoint URL must not contain userInfo credentials");
        }
        if (uri.getRawFragment() != null) {
            throw new IllegalArgumentException("Endpoint URL must not contain a fragment");
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new IllegalArgumentException("Endpoint URL must include a valid host");
        }
        String normalizedHost = host.toLowerCase(Locale.ROOT);
        if (normalizedHost.startsWith("[") && normalizedHost.endsWith("]")) {
            normalizedHost = normalizedHost.substring(1, normalizedHost.length() - 1);
        }

        if (!allowedHosts.isEmpty() && !matchesAllowlist(normalizedHost)) {
            throw new IllegalArgumentException("Endpoint host is not in allowed-hosts policy: " + normalizedHost);
        }

        if (!allowPrivateEndpoints) {
            if ("localhost".equals(normalizedHost)
                    || normalizedHost.endsWith(".localhost")
                    || normalizedHost.endsWith(".local")
                    || normalizedHost.endsWith(".internal")) {
                throw new IllegalArgumentException("Private or local endpoint host rejected: " + normalizedHost);
            }
            InetAddress[] addresses;
            try {
                addresses = dnsResolver.resolve(normalizedHost);
            } catch (UnknownHostException exception) {
                throw new IllegalArgumentException("Unable to resolve endpoint host: " + normalizedHost, exception);
            }
            if (addresses == null || addresses.length == 0) {
                throw new IllegalArgumentException("Endpoint host resolved to no addresses: " + normalizedHost);
            }
            for (InetAddress address : addresses) {
                if (isDisallowedAddress(address)) {
                    throw new IllegalArgumentException(
                            "Endpoint host resolves to prohibited non-public IP address: " + normalizedHost);
                }
            }
        }
        return uri;
    }

    private boolean matchesAllowlist(String host) {
        for (String entry : allowedHosts) {
            if (entry.startsWith(".")) {
                if (host.endsWith(entry) && host.length() > entry.length()) {
                    return true;
                }
            } else if (host.equals(entry)) {
                return true;
            }
        }
        return false;
    }

    static boolean isDisallowedAddress(InetAddress address) {
        if (address.isAnyLocalAddress()
                || address.isLoopbackAddress()
                || address.isLinkLocalAddress()
                || address.isSiteLocalAddress()
                || address.isMulticastAddress()) {
            return true;
        }
        byte[] bytes = address.getAddress();
        if (bytes.length == 4) {
            int b0 = bytes[0] & 0xFF;
            int b1 = bytes[1] & 0xFF;
            // 0.0.0.0/8 (this-network)
            if (b0 == 0) {
                return true;
            }
            // 100.64.0.0/10 (CGNAT / RFC 6598)
            if (b0 == 100 && b1 >= 64 && b1 <= 127) {
                return true;
            }
            // 169.254.0.0/16 (link-local & cloud metadata)
            if (b0 == 169 && b1 == 254) {
                return true;
            }
            // 198.18.0.0/15 (benchmarking)
            if (b0 == 198 && (b1 == 18 || b1 == 19)) {
                return true;
            }
            // 240.0.0.0/4 (reserved)
            if (b0 >= 240) {
                return true;
            }
        } else if (address instanceof Inet6Address inet6) {
            byte[] v6 = inet6.getAddress();
            // fc00::/7 (IPv6 Unique Local Address)
            if ((v6[0] & 0xFE) == 0xFC) {
                return true;
            }
        }
        return false;
    }

    private static Set<String> parseCsv(String csv) {
        if (csv == null || csv.isBlank()) {
            return Set.of();
        }
        return Arrays.stream(csv.split(","))
                .map(s -> s.trim().toLowerCase(Locale.ROOT))
                .filter(s -> !s.isBlank())
                .collect(Collectors.toUnmodifiableSet());
    }
}
