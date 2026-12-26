package com.trustrail.api.authorization;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.trustrail.api.audit.AuditChainWriter;
import com.trustrail.api.mandate.MandateRecord;
import com.trustrail.api.mandate.MandateRepository;
import com.trustrail.api.security.IntegrationActor;
import com.trustrail.api.security.TenantContext;
import com.trustrail.api.supplier.BankAccountRecord;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class ExecutionConsumeService {

    private final ConsumeRepository consumeRepository;
    private final AuthorizationDecisionRepository decisionRepository;
    private final AuthorizationDecisionService decisionService;
    private final SigningKeyRepository signingKeyRepository;
    private final MandateRepository mandateRepository;
    private final AuditChainWriter auditChainWriter;
    private final TenantContext tenantContext;
    private final ObjectMapper objectMapper;

    public ExecutionConsumeService(
            ConsumeRepository consumeRepository,
            AuthorizationDecisionRepository decisionRepository,
            AuthorizationDecisionService decisionService,
            SigningKeyRepository signingKeyRepository,
            MandateRepository mandateRepository,
            AuditChainWriter auditChainWriter,
            TenantContext tenantContext,
            ObjectMapper objectMapper) {
        this.consumeRepository = consumeRepository;
        this.decisionRepository = decisionRepository;
        this.decisionService = decisionService;
        this.signingKeyRepository = signingKeyRepository;
        this.mandateRepository = mandateRepository;
        this.auditChainWriter = auditChainWriter;
        this.tenantContext = tenantContext;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public ConsumeResponse consume(
            IntegrationActor actor, String idempotencyKey, ConsumeRequest request) {
        tenantContext.setTenant(actor.tenantId());
        validateIdempotencyKey(idempotencyKey);
        if (!actor.clientId().equals(request.integrationId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                    "integrationId does not match the authenticated OIDC client");
        }
        if (!decisionRepository.isActiveIntegration(actor.tenantId(), actor.clientId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Integration client is suspended");
        }

        String requestHash = hash(request.authorizationToken() + "\n" + request.transactionHash()
                + "\n" + request.integrationId());
        if (!consumeRepository.reserveIdempotency(
                actor.tenantId(), actor.integrationId(), idempotencyKey, requestHash)) {
            ConsumeRepository.ConsumeIdempotencyRecord existing = consumeRepository
                    .findIdempotencyForUpdate(actor.tenantId(), actor.integrationId(), idempotencyKey)
                    .orElseThrow(() -> new IllegalStateException("Execution idempotency record disappeared"));
            if (!requestHash.equals(existing.requestHash())) {
                throw new ResponseStatusException(HttpStatus.CONFLICT,
                        "Idempotency key was reused for another token consumption request");
            }
            if (existing.decisionId() == null || existing.consumedAt() == null) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "Token consumption is still pending");
            }
            return new ConsumeResponse(existing.decisionId(), request.transactionHash(), existing.consumedAt(), true);
        }

        UUID decisionId = tokenDecisionId(request.authorizationToken(), actor.tenantId());
        ConsumeRepository.TokenRecord token = consumeRepository
                .findTokenForUpdate(actor.tenantId(), hash(decisionId.toString()))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Authorization token is unknown"));
        if (!token.audience().equals(actor.clientId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Authorization token is bound to another integration");
        }
        if (!token.transactionHash().equals(request.transactionHash())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Transaction hash does not match authorization token");
        }
        if (token.consumedAt() != null) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Authorization token has already been consumed");
        }
        if (!token.expiresAt().isAfter(Instant.now())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Authorization token has expired");
        }

        AuthorizationDecisionRepository.StoredDecision stored = decisionRepository
                .findDecision(actor.tenantId(), decisionId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Authorization decision is missing"));
        if (!"ALLOW".equals(stored.decision()) || !stored.transactionHash().equals(request.transactionHash())
                || !actor.clientId().equals(stored.integrationId())) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Authorization token does not match an ALLOW decision");
        }
        verifySignedToken(request.authorizationToken(), stored);
        revalidateBeforeConsume(actor, stored);

        Instant consumedAt = consumeRepository.markConsumed(actor.tenantId(), token.tokenRowId(), actor.clientId());
        consumeRepository.markRequestConsumed(actor.tenantId(), decisionId);
        consumeRepository.completeIdempotency(actor.tenantId(), actor.integrationId(), idempotencyKey,
                decisionId, consumedAt);
        auditChainWriter.appendIntegration(actor.tenantId(), actor.integrationId(), "AUTHORIZATION_CONSUMED",
                "AUTHORIZATION_REQUEST", decisionId,
                java.util.Map.of("transactionHash", request.transactionHash(), "integrationId", actor.clientId()));
        return new ConsumeResponse(decisionId, request.transactionHash(), consumedAt, false);
    }

    private void revalidateBeforeConsume(
            IntegrationActor actor, AuthorizationDecisionRepository.StoredDecision decision) {
        var action = decision.actionPayloadJson();
        try {
            JsonNode root = objectMapper.readTree(action);
            JsonNode actionNode = root.path("action");
            UUID supplierId = UUID.fromString(actionNode.path("supplierId").asText());
            UUID bankAccountId = UUID.fromString(actionNode.path("bankAccountId").asText());
            java.math.BigDecimal amount = new java.math.BigDecimal(actionNode.path("amount").asText());
            String currency = actionNode.path("currency").asText();

            // Strict lock order matching AuthorizationDecisionService: supplier -> mandate -> bank account.
            boolean supplierActive = decisionRepository.lockAndCheckActiveSupplier(actor.tenantId(), supplierId);
            MandateRecord mandate = mandateRepository.findByIdForUpdate(actor.tenantId(), decision.mandateId())
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.CONFLICT, "Mandate no longer exists"));
            Instant now = Instant.now();
            if (!"ACTIVE".equals(mandate.status()) || mandate.validFrom().isAfter(now)
                    || !mandate.expiresAt().isAfter(now)) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "Mandate is no longer active and valid");
            }
            if (!mandate.agentId().equals(decision.agentId())
                    || !decisionRepository.isActiveAgent(actor.tenantId(), decision.agentId())
                    || !decisionRepository.isActiveIntegration(actor.tenantId(), actor.clientId())) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "Agent, mandate, or integration is no longer active");
            }
            if (decisionRepository.isIntegrationUnknownCircuitOpen(
                    actor.tenantId(), actor.clientId(), now.minus(1, java.time.temporal.ChronoUnit.HOURS), 4, 0.5)) {
                throw new ResponseStatusException(HttpStatus.CONFLICT,
                        "Integration circuit breaker is open due to elevated UNKNOWN execution rate");
            }
            if (!supplierActive || !mandate.allowedSupplierIds().contains(supplierId)
                    || !mandate.currency().equals(currency)
                    || amount.compareTo(mandate.maxPerTransaction()) > 0) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "Transaction no longer meets mandate scope");
            }
            BankAccountRecord account = decisionRepository.findAccount(actor.tenantId(), bankAccountId)
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.CONFLICT, "Supplier bank account is missing"));
            if (!account.supplierId().equals(supplierId) || !"ACTIVE".equals(account.status())
                    || !"VERIFIED".equals(account.verificationStatus()) || !currency.equals(account.currency())) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "Supplier bank account is no longer active and verified");
            }
            if (account.activatesAt() != null && account.activatesAt().isAfter(now)) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "Supplier bank account is still in cooling-off");
            }
            // TR-002 fail-closed: require exact match on fingerprint, key ID, account version, and mandate version.
            String boundFingerprint = actionNode.path("beneficiaryFingerprint").asText(null);
            String boundKeyId = actionNode.path("beneficiaryFingerprintKeyId").asText(null);
            if (boundFingerprint == null || boundFingerprint.isBlank()
                    || !boundFingerprint.equals(account.accountFingerprint())) {
                throw new ResponseStatusException(HttpStatus.CONFLICT,
                        "Beneficiary bank-account fingerprint is missing or changed after authorization");
            }
            if (boundKeyId == null || boundKeyId.isBlank()
                    || !boundKeyId.equals(account.fingerprintKeyId())) {
                throw new ResponseStatusException(HttpStatus.CONFLICT,
                        "Beneficiary bank-account fingerprint key ID is missing or changed after authorization");
            }
            if (!actionNode.path("beneficiaryAccountVersion").isIntegralNumber()
                    || actionNode.path("beneficiaryAccountVersion").asInt() != account.accountVersion()) {
                throw new ResponseStatusException(HttpStatus.CONFLICT,
                        "Beneficiary bank-account version is missing or changed after authorization");
            }
            if (!root.path("mandateVersion").isIntegralNumber()
                    || root.path("mandateVersion").asInt() != mandate.version()) {
                throw new ResponseStatusException(HttpStatus.CONFLICT,
                        "Mandate version is missing or changed after authorization");
            }
            Object receiptTenantEpoch = decision.receiptPayload() == null ? null : decision.receiptPayload().get("tenantEpoch");
            Object receiptMandateEpoch = decision.receiptPayload() == null ? null : decision.receiptPayload().get("mandateEpoch");
            if (receiptTenantEpoch instanceof Number num
                    && num.longValue() < decisionRepository.tenantRevocationEpoch(actor.tenantId())) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "Tenant revocation epoch advanced after authorization");
            }
            if (receiptMandateEpoch instanceof Number num
                    && num.longValue() < mandate.revocationEpoch()) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "Mandate revocation epoch advanced after authorization");
            }
            if (decisionRepository.totalAllowedAmount(actor.tenantId(), mandate.id()).compareTo(mandate.maxAmount()) > 0) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "Mandate limit is no longer available");
            }
        } catch (ResponseStatusException exception) {
            throw exception;
        } catch (Exception exception) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Stored authorization action is invalid");
        }
    }

    private void verifySignedToken(String token, AuthorizationDecisionRepository.StoredDecision stored) {
        try {
            String[] parts = token.split("\\.", -1);
            if (parts.length != 3 || parts[0].isBlank() || parts[1].isBlank() || parts[2].isBlank()) {
                throw new IllegalArgumentException("Malformed compact token");
            }
            JsonNode header = objectMapper.readTree(Base64.getUrlDecoder().decode(parts[0]));
            JsonNode claims = objectMapper.readTree(Base64.getUrlDecoder().decode(parts[1]));
            String algorithm = header.path("alg").asText();
            String type = header.path("typ").asText();
            String keyId = header.path("kid").asText();
            if (!"EdDSA".equals(algorithm) || !"JWT".equals(type) || !stored.keyId().equals(keyId)) {
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Authorization token header is invalid");
            }
            SigningKeyRepository.SigningKeyRecord signingKey = signingKeyRepository.findByKeyId(keyId)
                    .orElseThrow(() -> new ResponseStatusException(
                            HttpStatus.UNAUTHORIZED, "Authorization token signing key is unknown"));
            byte[] signingInput = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII);
            if (!DecisionSigningService.verifyEd25519(signingKey.publicKeyX509Base64(), signingInput, parts[2])) {
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Authorization token signature is invalid");
            }
            boolean claimsMatch = decisionService.tokenIssuer().equals(claims.path("iss").asText())
                    && stored.integrationId().equals(claims.path("aud").asText())
                    && stored.tenantId().toString().equals(claims.path("tenant_id").asText())
                    && stored.id().toString().equals(claims.path("decision_id").asText())
                    && stored.transactionHash().equals(claims.path("transaction_hash").asText())
                    && stored.mandateId().toString().equals(claims.path("mandate_id").asText())
                    && stored.id().toString().equals(claims.path("jti").asText())
                    && claims.path("iat").isIntegralNumber()
                    && claims.path("exp").isIntegralNumber()
                    && claims.path("iat").asLong() == stored.issuedAt().getEpochSecond()
                    && claims.path("exp").asLong() == stored.expiresAt().getEpochSecond();
            if (!claimsMatch) {
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Authorization token claims do not match decision");
            }
            Object expectedTenantEpoch = stored.receiptPayload() == null ? null : stored.receiptPayload().get("tenantEpoch");
            Object expectedMandateEpoch = stored.receiptPayload() == null ? null : stored.receiptPayload().get("mandateEpoch");
            if (expectedTenantEpoch instanceof Number num
                    && (!claims.path("tenant_epoch").isIntegralNumber() || claims.path("tenant_epoch").asLong() != num.longValue())) {
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Authorization token tenant_epoch mismatch");
            }
            if (expectedMandateEpoch instanceof Number num
                    && (!claims.path("mandate_epoch").isIntegralNumber() || claims.path("mandate_epoch").asLong() != num.longValue())) {
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Authorization token mandate_epoch mismatch");
            }
        } catch (ResponseStatusException exception) {
            throw exception;
        } catch (Exception exception) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Authorization token signature is invalid");
        }
    }

    private UUID tokenDecisionId(String token, UUID expectedTenant) {
        try {
            String[] parts = token.split("\\.", -1);
            if (parts.length != 3 || parts[0].isBlank() || parts[1].isBlank() || parts[2].isBlank()) {
                throw new IllegalArgumentException("Malformed compact token");
            }
            JsonNode claims = objectMapper.readTree(Base64.getUrlDecoder().decode(parts[1]));
            UUID tenantId = UUID.fromString(claims.path("tenant_id").asText());
            UUID decisionId = UUID.fromString(claims.path("jti").asText());
            if (!expectedTenant.equals(tenantId)) {
                throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Authorization token belongs to another tenant");
            }
            return decisionId;
        } catch (ResponseStatusException exception) {
            throw exception;
        } catch (Exception exception) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Authorization token is malformed");
        }
    }

    private static String hash(String value) {
        try {
            return java.util.HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }

    private static void validateIdempotencyKey(String key) {
        if (key == null || key.length() < 8 || key.length() > 150) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "Idempotency-Key must contain 8 to 150 characters");
        }
    }
}
