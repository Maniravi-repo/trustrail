package com.trustrail.api.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Instant;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.trustrail.api.agent.AgentAssertionVerifier;
import com.trustrail.api.agent.AgentCredentialRecord;
import com.trustrail.api.agent.AgentCredentialRepository;
import com.trustrail.api.supplier.SupplierAccountFingerprintService;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.server.ResponseStatusException;

class Pr18HardeningUnitTest {

    @Test
    void f05RuntimeDbRoleGuardRejectsSuperuserAndBypassRlsInProduction() {
        JdbcTemplate superRole = stubRoleJdbc("trustrail", true, false);
        assertThrows(IllegalStateException.class, () -> new RuntimeDbRoleGuard(superRole, true).verifyRuntimeRole());

        JdbcTemplate bypassRole = stubRoleJdbc("trustrail_bypass", false, true);
        assertThrows(IllegalStateException.class, () -> new RuntimeDbRoleGuard(bypassRole, true).verifyRuntimeRole());

        JdbcTemplate safeRole = stubRoleJdbc("trustrail_app", false, false);
        new RuntimeDbRoleGuard(safeRole, true).verifyRuntimeRole();

        // Non-production skips enforcement.
        new RuntimeDbRoleGuard(superRole, false).verifyRuntimeRole();
    }

    @Test
    void f11AgentAssertionRequiresJtiAndVerifiesRequestHashBinding() throws Exception {
        UUID tenantId = UUID.randomUUID();
        UUID agentId = UUID.randomUUID();
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        String pubB64 = Base64.getEncoder().encodeToString(pair.getPublic().getEncoded());
        ObjectMapper mapper = new ObjectMapper();
        Set<String> seenJtis = new HashSet<>();

        AgentCredentialRepository credRepo = new AgentCredentialRepository(null) {
            @Override
            public Optional<AgentCredentialRecord> findActiveByKeyId(UUID t, UUID a, String kid) {
                return Optional.of(new AgentCredentialRecord(
                        UUID.randomUUID(), t, a, "PRIVATE_KEY_JWT", kid, pubB64, "ACTIVE",
                        Instant.now().plusSeconds(3600), Instant.now()));
            }
        };
        JdbcTemplate jdbc = new JdbcTemplate() {
            @Override
            public int update(String sql, Object... args) {
                String jti = String.valueOf(args[2]);
                return seenJtis.add(jti) ? 1 : 0;
            }
        };

        AgentAssertionVerifier prodVerifier =
                new AgentAssertionVerifier(credRepo, jdbc, mapper, "trustrail-api", true);

        // Missing jti -> 401.
        String noJti = signAssertion(mapper, pair, agentId, "k1", null, "hash-abc");
        assertEquals(HttpStatus.UNAUTHORIZED, assertThrows(ResponseStatusException.class,
                () -> prodVerifier.verify(tenantId, agentId, noJti, "hash-abc")).getStatusCode());

        // Missing req_hash in prod -> 401.
        String noReqHash = signAssertion(mapper, pair, agentId, "k1", "jti-1", null);
        assertEquals(HttpStatus.UNAUTHORIZED, assertThrows(ResponseStatusException.class,
                () -> prodVerifier.verify(tenantId, agentId, noReqHash, "hash-abc")).getStatusCode());

        // Mismatched req_hash -> 401.
        String wrongHash = signAssertion(mapper, pair, agentId, "k1", "jti-2", "hash-OTHER");
        assertEquals(HttpStatus.UNAUTHORIZED, assertThrows(ResponseStatusException.class,
                () -> prodVerifier.verify(tenantId, agentId, wrongHash, "hash-abc")).getStatusCode());

        // Matching jti + req_hash -> accepted once; replay rejected (401).
        String valid = signAssertion(mapper, pair, agentId, "k1", "jti-ok", "hash-abc");
        assertEquals("k1", prodVerifier.verify(tenantId, agentId, valid, "hash-abc").keyId());
        assertEquals(HttpStatus.UNAUTHORIZED, assertThrows(ResponseStatusException.class,
                () -> prodVerifier.verify(tenantId, agentId, valid, "hash-abc")).getStatusCode());
    }

    @Test
    void f12SupplierAccountFingerprintServiceComputesServerSideHmacAndFailsClosed() {
        String key = "super-secret-supplier-hmac-key-2026";
        SupplierAccountFingerprintService prod = new SupplierAccountFingerprintService(key, "hmac-v2", true);

        // Blank evidenceReference rejected.
        assertEquals(HttpStatus.UNPROCESSABLE_ENTITY, assertThrows(ResponseStatusException.class,
                () -> prod.resolve("", "US", "USD", "021000021", "1234567890", "  ")).getStatusCode());

        // Caller-asserted fingerprint rejected in production.
        assertEquals(HttpStatus.UNPROCESSABLE_ENTITY, assertThrows(ResponseStatusException.class,
                () -> prod.resolve("fp-caller", "US", "USD", null, null, "bank-letter-1")).getStatusCode());

        // Server-side HMAC computation is deterministic and changes with account number.
        var fp1 = prod.resolve(null, "US", "USD", "021000021", "1234 5678 90", "bank-letter-1");
        var fp2 = prod.resolve(null, "us", "usd", "021000021", "1234567890", "bank-letter-1");
        var fpOther = prod.resolve(null, "US", "USD", "021000021", "9999999999", "bank-letter-2");
        assertEquals(fp1.fingerprint(), fp2.fingerprint());
        assertNotEquals(fp1.fingerprint(), fpOther.fingerprint());
        assertEquals("HMAC-SHA-256", fp1.algorithm());
        assertEquals("hmac-v2", fp1.keyId());
        assertEquals(64, fp1.fingerprint().length());

        // Missing/short HMAC key fails closed.
        SupplierAccountFingerprintService noKey = new SupplierAccountFingerprintService("", "k", true);
        assertEquals(HttpStatus.SERVICE_UNAVAILABLE, assertThrows(ResponseStatusException.class,
                () -> noKey.resolve(null, "US", "USD", "021000021", "1234567890", "letter")).getStatusCode());
        assertTrue(true);
    }

    private static JdbcTemplate stubRoleJdbc(String roleName, boolean isSuper, boolean bypassRls) {
        return new JdbcTemplate() {
            @Override
            public Map<String, Object> queryForMap(String sql) {
                return Map.of("role_name", roleName, "rolsuper", isSuper, "rolbypassrls", bypassRls);
            }
        };
    }

    private static String signAssertion(
            ObjectMapper mapper, KeyPair pair, UUID agentId, String kid, String jti, String reqHash) throws Exception {
        long now = Instant.now().getEpochSecond();
        Base64.Encoder b64u = Base64.getUrlEncoder().withoutPadding();
        String header = b64u.encodeToString(
                mapper.writeValueAsBytes(Map.of("alg", "EdDSA", "typ", "JWT", "kid", kid)));
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", agentId.toString());
        claims.put("sub", agentId.toString());
        claims.put("aud", "trustrail-api");
        claims.put("iat", now);
        claims.put("exp", now + 120);
        if (jti != null) {
            claims.put("jti", jti);
        }
        if (reqHash != null) {
            claims.put("req_hash", reqHash);
        }
        String input = header + "." + b64u.encodeToString(mapper.writeValueAsBytes(claims));
        Signature sig = Signature.getInstance("Ed25519");
        sig.initSign(pair.getPrivate());
        sig.update(input.getBytes(StandardCharsets.US_ASCII));
        return input + "." + b64u.encodeToString(sig.sign());
    }
}
