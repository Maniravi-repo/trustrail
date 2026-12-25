package com.trustrail.api.webauthn;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.trustrail.api.audit.AuditChainWriter;
import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantContext;
import com.yubico.webauthn.AssertionRequest;
import com.yubico.webauthn.AssertionResult;
import com.yubico.webauthn.FinishAssertionOptions;
import com.yubico.webauthn.FinishRegistrationOptions;
import com.yubico.webauthn.RegistrationResult;
import com.yubico.webauthn.RelyingParty;
import com.yubico.webauthn.StartAssertionOptions;
import com.yubico.webauthn.StartRegistrationOptions;
import com.yubico.webauthn.data.AuthenticatorSelectionCriteria;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.PublicKeyCredential;
import com.yubico.webauthn.data.PublicKeyCredentialCreationOptions;
import com.yubico.webauthn.data.RelyingPartyIdentity;
import com.yubico.webauthn.data.ResidentKeyRequirement;
import com.yubico.webauthn.data.UserIdentity;
import com.yubico.webauthn.data.UserVerificationRequirement;
import com.yubico.webauthn.exception.AssertionFailedException;
import com.yubico.webauthn.exception.RegistrationFailedException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class WebAuthnService {

    private final JdbcTemplate jdbcTemplate;
    private final ObjectMapper objectMapper;
    private final WebAuthnChallengeRepository challengeRepository;
    private final AuditChainWriter auditChainWriter;
    private final TenantContext tenantContext;
    private final String rpId;
    private final String rpName;
    private final Set<String> allowedOrigins;
    private final boolean requireEnrollmentGrant;
    private final SecureRandom secureRandom = new SecureRandom();

    public WebAuthnService(
            JdbcTemplate jdbcTemplate,
            ObjectMapper objectMapper,
            WebAuthnChallengeRepository challengeRepository,
            AuditChainWriter auditChainWriter,
            TenantContext tenantContext,
            @Value("${trustrail.webauthn.rp-id}") String rpId,
            @Value("${trustrail.webauthn.rp-name}") String rpName,
            @Value("${trustrail.webauthn.allowed-origins}") String allowedOrigins,
            @Value("${trustrail.webauthn.require-enrollment-grant:true}") boolean requireEnrollmentGrant) {
        this.jdbcTemplate = jdbcTemplate;
        this.objectMapper = objectMapper;
        this.challengeRepository = challengeRepository;
        this.auditChainWriter = auditChainWriter;
        this.tenantContext = tenantContext;
        this.rpId = rpId;
        this.rpName = rpName;
        this.requireEnrollmentGrant = requireEnrollmentGrant;
        this.allowedOrigins = Arrays.stream(allowedOrigins.split(","))
                .map(String::trim)
                .filter(origin -> !origin.isEmpty())
                .collect(Collectors.toUnmodifiableSet());
        if (this.allowedOrigins.isEmpty()) {
            throw new IllegalArgumentException("At least one WebAuthn origin must be configured");
        }
    }

    @Transactional
    public WebAuthnEnrollmentGrantResponse issueEnrollmentGrant(TenantActor issuer, UUID targetUserId) {
        tenantContext.setTenant(issuer.tenantId());
        issuer.requireAnyRole("ADMIN");
        if (issuer.userId().equals(targetUserId)) {
            throw new ResponseStatusException(
                    HttpStatus.FORBIDDEN, "An administrator cannot issue a passkey enrollment grant to themselves");
        }
        Boolean activeTarget = jdbcTemplate.queryForObject("""
                SELECT EXISTS (SELECT 1 FROM users WHERE tenant_id = ? AND id = ? AND status = 'ACTIVE')
                """, Boolean.class, issuer.tenantId(), targetUserId);
        if (!Boolean.TRUE.equals(activeTarget)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Target user not found or inactive in tenant");
        }
        byte[] raw = new byte[32];
        secureRandom.nextBytes(raw);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
        String tokenHash = sha256Hex(token);
        Instant expiresAt = Instant.now().plusSeconds(900);
        UUID grantId = jdbcTemplate.queryForObject("""
                INSERT INTO webauthn_enrollment_grants (tenant_id, user_id, grant_token_hash, issued_by, expires_at)
                VALUES (?, ?, ?, ?, ?)
                RETURNING id
                """, UUID.class, issuer.tenantId(), targetUserId, tokenHash, issuer.userId(), Timestamp.from(expiresAt));
        auditChainWriter.append(issuer.tenantId(), issuer.userId(), "WEBAUTHN_ENROLLMENT_GRANT_ISSUED",
                "USER", targetUserId, Map.of("grantId", grantId, "expiresAt", expiresAt.toString()));
        return new WebAuthnEnrollmentGrantResponse(grantId, targetUserId, token, expiresAt);
    }

    /**
     * Checks enrollment authorization for registering a passkey.
     * Already-enrolled accounts ALWAYS require an admin-issued single-use grant token.
     * First-time bootstrap also requires a grant when requireEnrollmentGrant is true.
     */
    @Transactional(propagation = Propagation.MANDATORY)
    public void verifyEnrollmentAuthorization(TenantActor actor, String enrollmentGrantToken, boolean consume) {
        tenantContext.setTenant(actor.tenantId());
        // Lock the user row to serialize concurrent first-time enrollments.
        jdbcTemplate.query("SELECT id FROM users WHERE tenant_id = ? AND id = ? FOR UPDATE",
                rs -> null, actor.tenantId(), actor.userId());
        JdbcWebAuthnCredentialRepository credentials = credentialRepository(actor.tenantId());
        boolean hasExisting = !credentials.getCredentialIdsForUsername(actor.userId().toString()).isEmpty();
        if (!hasExisting && !requireEnrollmentGrant) {
            return;
        }
        if (enrollmentGrantToken == null || enrollmentGrantToken.isBlank()) {
            throw new ResponseStatusException(
                    HttpStatus.FORBIDDEN,
                    hasExisting
                            ? "Adding another passkey requires an admin-issued enrollment grant"
                            : "First passkey enrollment requires an admin-issued enrollment grant");
        }
        String tokenHash = sha256Hex(enrollmentGrantToken.trim());
        UUID grantId = jdbcTemplate.query("""
                SELECT id
                FROM webauthn_enrollment_grants
                WHERE tenant_id = ? AND user_id = ? AND grant_token_hash = ?
                  AND consumed_at IS NULL AND expires_at > now()
                FOR UPDATE
                """, rs -> rs.next() ? rs.getObject("id", UUID.class) : null,
                actor.tenantId(), actor.userId(), tokenHash);
        if (grantId == null) {
            throw new ResponseStatusException(
                    HttpStatus.FORBIDDEN, "Passkey enrollment grant is invalid, expired, or already used");
        }
        if (consume) {
            int updated = jdbcTemplate.update("""
                    UPDATE webauthn_enrollment_grants
                    SET consumed_at = now()
                    WHERE tenant_id = ? AND id = ? AND consumed_at IS NULL
                    """, actor.tenantId(), grantId);
            if (updated != 1) {
                throw new ResponseStatusException(
                        HttpStatus.FORBIDDEN, "Passkey enrollment grant was already consumed");
            }
        }
    }

    @Transactional
    public WebAuthnChallengeResponse startRegistration(TenantActor actor) {
        tenantContext.setTenant(actor.tenantId());
        JdbcWebAuthnCredentialRepository credentials = credentialRepository(actor.tenantId());
        PublicKeyCredentialCreationOptions request = relyingParty(credentials)
                .startRegistration(StartRegistrationOptions.builder()
                        .user(UserIdentity.builder()
                                .name(actor.userId().toString())
                                .displayName(actor.externalSubject())
                                .id(userHandle(actor.userId()))
                                .build())
                        .authenticatorSelection(AuthenticatorSelectionCriteria.builder()
                                .residentKey(ResidentKeyRequirement.PREFERRED)
                                .userVerification(UserVerificationRequirement.REQUIRED)
                                .build())
                        .build());
        try {
            return createChallenge(actor, "CREDENTIAL_REGISTRATION", null, null,
                    request.toJson(), request.toCredentialsCreateJson());
        } catch (JsonProcessingException exception) {
            throw new IllegalStateException("Could not serialize the WebAuthn registration request", exception);
        }
    }

    @Transactional
    public void finishRegistration(TenantActor actor, WebAuthnRegistrationRequest registration) {
        tenantContext.setTenant(actor.tenantId());
        verifyEnrollmentAuthorization(actor, registration.enrollmentGrantToken(), true);
        WebAuthnChallengeRecord challenge = challengeRepository.findForUpdate(
                        actor.tenantId(), actor.userId(), registration.challengeId(), "CREDENTIAL_REGISTRATION")
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.CONFLICT, "WebAuthn registration challenge is missing, expired, or already used"));

        try {
            PublicKeyCredentialCreationOptions request = PublicKeyCredentialCreationOptions.fromJson(challenge.requestJson());
            var credential = PublicKeyCredential.parseRegistrationResponseJson(
                    objectMapper.writeValueAsString(registration.credential()));
            RegistrationResult result = relyingParty(credentialRepository(actor.tenantId()))
                    .finishRegistration(FinishRegistrationOptions.builder()
                            .request(request)
                            .response(credential)
                            .build());
            if (!result.isUserVerified()) {
                throw new ResponseStatusException(HttpStatus.FORBIDDEN, "WebAuthn user verification is required");
            }
            credentialRepository(actor.tenantId()).store(
                    actor.userId(), result.getKeyId().getId(), result.getPublicKeyCose(), result.getSignatureCount());
            challengeRepository.consume(actor.tenantId(), challenge.id());
            auditChainWriter.append(actor.tenantId(), actor.userId(), "WEBAUTHN_CREDENTIAL_REGISTERED",
                    "USER", actor.userId(),
                    Map.of("credentialId", result.getKeyId().getId().getBase64Url()));
        } catch (RegistrationFailedException | IOException exception) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "WebAuthn registration was not valid");
        } catch (DuplicateKeyException exception) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "This WebAuthn credential is already registered");
        }
    }

    @Transactional
    public WebAuthnChallengeResponse startMandateApproval(
            TenantActor actor, UUID mandateId, String payloadHash) {
        tenantContext.setTenant(actor.tenantId());
        JdbcWebAuthnCredentialRepository credentials = credentialRepository(actor.tenantId());
        if (credentials.getCredentialIdsForUsername(actor.userId().toString()).isEmpty()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Register a passkey before approving mandates");
        }
        AssertionRequest request = relyingParty(credentials)
                .startAssertion(StartAssertionOptions.builder()
                        .username(actor.userId().toString())
                        .userVerification(UserVerificationRequirement.REQUIRED)
                        .build());
        try {
            return createChallenge(actor, "MANDATE_APPROVAL", mandateId, payloadHash,
                    request.toJson(), request.toCredentialsGetJson());
        } catch (JsonProcessingException exception) {
            throw new IllegalStateException("Could not serialize the WebAuthn approval request", exception);
        }
    }

    @Transactional
    public VerifiedWebAuthnAssertion verifyMandateApproval(
            TenantActor actor,
            UUID mandateId,
            UUID challengeId,
            String payloadHash,
            JsonNode assertion) {
        tenantContext.setTenant(actor.tenantId());
        WebAuthnChallengeRecord challenge = challengeRepository.findForUpdate(
                        actor.tenantId(), actor.userId(), challengeId, "MANDATE_APPROVAL")
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.CONFLICT, "WebAuthn approval challenge is missing, expired, or already used"));
        if (!mandateId.equals(challenge.resourceId()) || !payloadHash.equals(challenge.payloadHash())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Approval challenge does not match this mandate");
        }

        String assertionJson;
        try {
            assertionJson = objectMapper.writeValueAsString(assertion);
            AssertionRequest request = AssertionRequest.fromJson(challenge.requestJson());
            var credential = PublicKeyCredential.parseAssertionResponseJson(assertionJson);
            JdbcWebAuthnCredentialRepository credentials = credentialRepository(actor.tenantId());
            AssertionResult result = relyingParty(credentials)
                    .finishAssertion(FinishAssertionOptions.builder()
                            .request(request)
                            .response(credential)
                            .build());
            if (!result.isSuccess() || !result.isUserVerified()
                    || !actor.userId().toString().equals(result.getUsername())) {
                throw new ResponseStatusException(HttpStatus.FORBIDDEN, "WebAuthn assertion did not verify for this user");
            }
            credentials.updateSignatureCount(actor.userId(), result.getCredentialId(), result.getSignatureCount());
            challengeRepository.consume(actor.tenantId(), challenge.id());
            return new VerifiedWebAuthnAssertion(
                    challenge.id(), result.getCredentialId().getBase64Url(), assertionJson);
        } catch (AssertionFailedException | IOException exception) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "WebAuthn assertion did not verify");
        }
    }

    @Transactional
    public WebAuthnChallengeResponse startActionApproval(
            TenantActor actor, String payloadHash) {
        tenantContext.setTenant(actor.tenantId());
        JdbcWebAuthnCredentialRepository credentials = credentialRepository(actor.tenantId());
        if (credentials.getCredentialIdsForUsername(actor.userId().toString()).isEmpty()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Register a passkey before approving actions");
        }
        AssertionRequest request = relyingParty(credentials)
                .startAssertion(StartAssertionOptions.builder()
                        .username(actor.userId().toString())
                        .userVerification(UserVerificationRequirement.REQUIRED)
                        .build());
        try {
            return createChallenge(actor, "ACTION_APPROVAL", null, payloadHash,
                    request.toJson(), request.toCredentialsGetJson());
        } catch (JsonProcessingException exception) {
            throw new IllegalStateException("Could not serialize the WebAuthn action approval request", exception);
        }
    }

    @Transactional
    public VerifiedWebAuthnAssertion verifyActionApproval(
            TenantActor actor, UUID challengeId, String payloadHash, JsonNode assertion) {
        tenantContext.setTenant(actor.tenantId());
        WebAuthnChallengeRecord challenge = challengeRepository.findForUpdate(
                        actor.tenantId(), actor.userId(), challengeId, "ACTION_APPROVAL")
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.CONFLICT, "WebAuthn action challenge is missing, expired, or already used"));
        if (!payloadHash.equals(challenge.payloadHash())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "WebAuthn challenge does not match this approval action");
        }

        String assertionJson;
        try {
            assertionJson = objectMapper.writeValueAsString(assertion);
            AssertionRequest request = AssertionRequest.fromJson(challenge.requestJson());
            var credential = PublicKeyCredential.parseAssertionResponseJson(assertionJson);
            JdbcWebAuthnCredentialRepository credentials = credentialRepository(actor.tenantId());
            AssertionResult result = relyingParty(credentials)
                    .finishAssertion(FinishAssertionOptions.builder()
                            .request(request)
                            .response(credential)
                            .build());
            if (!result.isSuccess() || !result.isUserVerified()
                    || !actor.userId().toString().equals(result.getUsername())) {
                throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                        "WebAuthn assertion did not verify for this user");
            }
            credentials.updateSignatureCount(actor.userId(), result.getCredentialId(), result.getSignatureCount());
            challengeRepository.consume(actor.tenantId(), challenge.id());
            return new VerifiedWebAuthnAssertion(
                    challenge.id(), result.getCredentialId().getBase64Url(), assertionJson);
        } catch (AssertionFailedException | IOException exception) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "WebAuthn assertion did not verify");
        }
    }

    private WebAuthnChallengeResponse createChallenge(
            TenantActor actor,
            String purpose,
            UUID resourceId,
            String payloadHash,
            String requestJson,
            String optionsJson) {
        try {
            UUID challengeId = challengeRepository.create(
                    actor.tenantId(), actor.userId(), purpose, resourceId, requestJson, payloadHash);
            JsonNode options = objectMapper.readTree(optionsJson);
            return new WebAuthnChallengeResponse(challengeId, options);
        } catch (JsonProcessingException exception) {
            throw new IllegalStateException("Could not serialize the WebAuthn challenge", exception);
        }
    }

    private JdbcWebAuthnCredentialRepository credentialRepository(UUID tenantId) {
        return new JdbcWebAuthnCredentialRepository(jdbcTemplate, tenantId);
    }

    private RelyingParty relyingParty(JdbcWebAuthnCredentialRepository credentials) {
        return RelyingParty.builder()
                .identity(RelyingPartyIdentity.builder().id(rpId).name(rpName).build())
                .credentialRepository(credentials)
                .origins(allowedOrigins)
                .build();
    }

    private static ByteArray userHandle(UUID userId) {
        return new ByteArray(java.nio.ByteBuffer.allocate(16)
                .putLong(userId.getMostSignificantBits())
                .putLong(userId.getLeastSignificantBits())
                .array());
    }

    private static String sha256Hex(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }
}
