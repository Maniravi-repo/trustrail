package com.trustrail.api.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.net.InetAddress;
import java.net.URI;

import org.junit.jupiter.api.Test;

class EndpointSecurityValidatorTest {

    @Test
    void rejectsNonHttpsCredentialsFragmentsLocalAndMetadataEndpoints() {
        EndpointSecurityValidator validator = new EndpointSecurityValidator(
                false,
                "gateway.corp.example,.trustrail-gw.example",
                host -> switch (host) {
                    case "gw.trustrail-gw.example" -> new InetAddress[] { InetAddress.getByName("93.184.216.34") };
                    case "dual.trustrail-gw.example" -> new InetAddress[] {
                            InetAddress.getByName("93.184.216.34"),
                            InetAddress.getByName("169.254.169.254")
                    };
                    case "meta.trustrail-gw.example" -> new InetAddress[] { InetAddress.getByName("169.254.169.254") };
                    case "priv.trustrail-gw.example" -> new InetAddress[] { InetAddress.getByName("10.20.30.40") };
                    case "cgnat.trustrail-gw.example" -> new InetAddress[] { InetAddress.getByName("100.64.10.1") };
                    case "ula.trustrail-gw.example" -> new InetAddress[] { InetAddress.getByName("fc00::1") };
                    case "loop.trustrail-gw.example" -> new InetAddress[] { InetAddress.getByName("127.0.0.1") };
                    case "v6loop.trustrail-gw.example" -> new InetAddress[] { InetAddress.getByName("::1") };
                    case "zero.trustrail-gw.example" -> new InetAddress[] { InetAddress.getByName("0.0.0.0") };
                    case "linkv6.trustrail-gw.example" -> new InetAddress[] { InetAddress.getByName("fe80::1") };
                    default -> new InetAddress[] { InetAddress.getByName("93.184.216.34") };
                });

        // Allowed public HTTPS endpoints matching exact host or .suffix.
        URI ok = validator.validateAndNormalize("https://gw.trustrail-gw.example:8443/");
        assertEquals("https://gw.trustrail-gw.example:8443", ok.toString());
        assertEquals("https://gateway.corp.example",
                validator.validateAndNormalize("https://gateway.corp.example").toString());

        // Scheme, credentials, fragment, allowlist spoofing.
        assertThrows(IllegalArgumentException.class, () -> validator.validateAndNormalize("http://gw.trustrail-gw.example"));
        assertThrows(IllegalArgumentException.class, () -> validator.validateAndNormalize("file:///etc/passwd"));
        assertThrows(IllegalArgumentException.class, () -> validator.validateAndNormalize("https://user:pass@gw.trustrail-gw.example"));
        assertThrows(IllegalArgumentException.class, () -> validator.validateAndNormalize("https://gw.trustrail-gw.example#frag"));
        assertThrows(IllegalArgumentException.class, () -> validator.validateAndNormalize("https://evil-trustrail-gw.example"));
        assertThrows(IllegalArgumentException.class, () -> validator.validateAndNormalize("https://other.example.com"));
        assertThrows(IllegalArgumentException.class, () -> validator.validateAndNormalize("https://localhost"));
        assertThrows(IllegalArgumentException.class, () -> validator.validateAndNormalize("https://svc.internal"));

        // Non-public IPs and dual-homed DNS bypass.
        assertThrows(IllegalArgumentException.class, () -> validator.validateAndNormalize("https://dual.trustrail-gw.example"));
        assertThrows(IllegalArgumentException.class, () -> validator.validateAndNormalize("https://meta.trustrail-gw.example"));
        assertThrows(IllegalArgumentException.class, () -> validator.validateAndNormalize("https://priv.trustrail-gw.example"));
        assertThrows(IllegalArgumentException.class, () -> validator.validateAndNormalize("https://cgnat.trustrail-gw.example"));
        assertThrows(IllegalArgumentException.class, () -> validator.validateAndNormalize("https://ula.trustrail-gw.example"));
        assertThrows(IllegalArgumentException.class, () -> validator.validateAndNormalize("https://loop.trustrail-gw.example"));
        assertThrows(IllegalArgumentException.class, () -> validator.validateAndNormalize("https://v6loop.trustrail-gw.example"));
        assertThrows(IllegalArgumentException.class, () -> validator.validateAndNormalize("https://zero.trustrail-gw.example"));
        assertThrows(IllegalArgumentException.class, () -> validator.validateAndNormalize("https://linkv6.trustrail-gw.example"));
    }
}
