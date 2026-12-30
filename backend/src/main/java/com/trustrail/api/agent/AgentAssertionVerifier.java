package com.trustrail.api.agent;

import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.trustrail.api.authorization.DecisionSigningService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

/**
 * Verifies short-lived Ed25519 agent assertions ({@code X-Agent-Assertion}).
 * Enforces mandatory single-use {@code jti} replay protection and cryptographic
 * {@code req_hash} binding to the canonical request body (F-11).
 */
@Component
public class AgentAssertionVerifier {

    private static final long MAX_LIFETIME_SECONDS = 300;
    private final AgentCredentialRepository credentialRepository;
    private final JdbcTemplate jdbcTemplate;
    private final ObjectMapper objectMapper;
    private final String expectedAudience;
    private final boolean requireRequestHash;

    public AgentAssertionVerifier(
            AgentCredentialRepository credentialRepository,
            JdbcTemplate jdbcTemplate,
            ObjectMapper objectMapper,
            String expectedAudience) {
        this(credentialRepository, jdbcTemplate, objectMapper, expectedAudience, false);
    }

    @Autowired
    public AgentAssertionVerifier(
            AgentCredentialRepository credentialRepository,
            JdbcTemplate jdbcTemplate,
            ObjectMapper objectMapper,
            @Value("${OIDC_AUDIENCE:trustrail-api}") String expectedAudience,
            @Value("${trustrail.production-mode:false}") boolean requireRequestHash) {
        this.credentialRepository = credentialRepository;
        this.jdbcTemplate = jdbcTemplate;
        this.objectMapper = objectMapper;
        this.expectedAudience = expectedAudience;
        this.requireRequestHash = requireRequestHash;
    }

    public AgentCredentialRecord verify(UUID tenantId, UUID agentId, String compactJwt) {
        return verify(tenantId, agentId, compactJwt, null);
    }

    public AgentCredentialRecord verify(
            UUID tenantId, UUID agentId, String compactJwt, String expectedRequestHash) {
        try {
            String[] parts = compactJwt.split("\\.", -1);
            if (parts.length != 3 || parts[0].isBlank() || parts[1].isBlank() || parts[2].isBlank()) {
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Agent assertion is malformed");
            }
            JsonNode header = objectMapper.readTree(Base64.getUrlDecoder().decode(parts[0]));
            JsonNode claims = objectMapper.readTree(Base64.getUrlDecoder().decode(parts[1]));
            if (!"EdDSA".equals(header.path("alg").asText())) {
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Agent assertion must use EdDSA");
            }
            String keyId = header.path("kid").asText();
            if (keyId.isBlank()) {
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Agent assertion is missing kid");
            }
            AgentCredentialRecord credential = credentialRepository
                    .findActiveByKeyId(tenantId, agentId, keyId)
                    .orElseThrow(() -> new ResponseStatusException(
                            HttpStatus.UNAUTHORIZED, "Agent signing credential is unknown, rotated, or expired"));
            byte[] signingInput = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII);
            if (!DecisionSigningService.verifyEd25519(credential.publicKeyReference(), signingInput, parts[2])) {
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Agent assertion signature is invalid");
            }
            String subject = claims.path("sub").asText();
            String issuer = claims.path("iss").asText();
            String audience = claims.path("aud").asText();
            if (!agentId.toString().equals(subject) || !agentId.toString().equals(issuer)
                    || !expectedAudience.equals(audience)) {
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Agent assertion claims are invalid");
            }
            if (!claims.path("exp").isIntegralNumber() || !claims.path("iat").isIntegralNumber()) {
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Agent assertion is missing iat/exp");
            }
            long iat = claims.path("iat").asLong();
            long exp = claims.path("exp").asLong();
            long now = Instant.now().getEpochSecond();
            if (exp <= now || exp - iat > MAX_LIFETIME_SECONDS || iat > now + 30) {
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Agent assertion is expired or invalidly bounded");
            }

            // F-11: jti is strictly mandatory for single-use replay prevention.
            String jti = claims.path("jti").asText("");
            if (jti.isBlank()) {
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Agent assertion is missing required jti");
            }

            // F-11: Bind assertion to canonical request hash (mandatory in production; always verified if present).
            String reqHashClaim = claims.path("req_hash").asText("");
            if (requireRequestHash && reqHashClaim.isBlank()) {
                throw new ResponseStatusException(
                        HttpStatus.UNAUTHORIZED, "Agent assertion is missing required req_hash binding");
            }
            if (!reqHashClaim.isBlank() && expectedRequestHash != null && !expectedRequestHash.isBlank()
                    && !java.security.MessageDigest.isEqual(
                            expectedRequestHash.getBytes(StandardCharsets.UTF_8),
                            reqHashClaim.getBytes(StandardCharsets.UTF_8))) {
                throw new ResponseStatusException(
                        HttpStatus.UNAUTHORIZED, "Agent assertion req_hash does not match request body");
            }

            int inserted = jdbcTemplate.update("""
                    INSERT INTO agent_assertion_jtis (tenant_id, agent_id, jti, expires_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT (tenant_id, agent_id, jti) DO NOTHING
                    """, tenantId, agentId, jti, Timestamp.from(Instant.ofEpochSecond(exp)));
            if (inserted == 0) {
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Agent assertion jti was already used");
            }
            return credential;
        } catch (ResponseStatusException exception) {
            throw exception;
        } catch (Exception exception) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Agent assertion verification failed");
        }
    }
}
