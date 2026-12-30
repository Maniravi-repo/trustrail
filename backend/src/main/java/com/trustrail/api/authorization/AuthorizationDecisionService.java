package com.trustrail.api.authorization;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.trustrail.api.agent.AgentAssertionVerifier;
import com.trustrail.api.agent.AgentCredentialRecord;
import com.trustrail.api.audit.AuditChainWriter;
import com.trustrail.api.mandate.MandateRecord;
import com.trustrail.api.mandate.MandateRepository;
import com.trustrail.api.policy.PolicyEvaluationContext;
import com.trustrail.api.policy.PolicyEvaluationResult;
import com.trustrail.api.policy.PolicyEvaluator;
import com.trustrail.api.policy.PolicySetRecord;
import com.trustrail.api.policy.PolicySetRepository;
import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantContext;
import com.trustrail.api.supplier.BankAccountRecord;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class AuthorizationDecisionService {

    private static final long TOKEN_LIFETIME_SECONDS = 300;
    private final AuthorizationDecisionRepository repository;
    private final MandateRepository mandateRepository;
    private final PolicySetRepository policySetRepository;
    private final PolicyEvaluator policyEvaluator;
    private final AgentAssertionVerifier agentAssertionVerifier;
    private final TenantContext tenantContext;
    private final TenantDecisionSignerResolver signerResolver;
    private final AuditChainWriter auditChainWriter;
    private final ObjectMapper objectMapper;
    private final String tokenIssuer;

    public AuthorizationDecisionService(
            AuthorizationDecisionRepository repository,
            MandateRepository mandateRepository,
            PolicySetRepository policySetRepository,
            PolicyEvaluator policyEvaluator,
            AgentAssertionVerifier agentAssertionVerifier,
            TenantContext tenantContext,
            DecisionSigner signingService,
            AuditChainWriter auditChainWriter,
            ObjectMapper objectMapper,
            String tokenIssuer) {
        this(repository, mandateRepository, policySetRepository, policyEvaluator, agentAssertionVerifier,
                tenantContext, TenantDecisionSignerResolver.single(signingService),
                auditChainWriter, objectMapper, tokenIssuer);
    }

    @org.springframework.beans.factory.annotation.Autowired
    public AuthorizationDecisionService(
            AuthorizationDecisionRepository repository,
            MandateRepository mandateRepository,
            PolicySetRepository policySetRepository,
            PolicyEvaluator policyEvaluator,
            AgentAssertionVerifier agentAssertionVerifier,
            TenantContext tenantContext,
            TenantDecisionSignerResolver signerResolver,
            AuditChainWriter auditChainWriter,
            ObjectMapper objectMapper,
            @Value("${trustrail.authorization.token-issuer:trustrail-local}") String tokenIssuer) {
        this.repository = repository;
        this.mandateRepository = mandateRepository;
        this.policySetRepository = policySetRepository;
        this.policyEvaluator = policyEvaluator;
        this.agentAssertionVerifier = agentAssertionVerifier;
        this.tenantContext = tenantContext;
        this.signerResolver = signerResolver;
        this.auditChainWriter = auditChainWriter;
        this.objectMapper = objectMapper;
        this.tokenIssuer = tokenIssuer;
    }

    @Transactional
    public AuthorizationDecisionResponse evaluate(
            TenantActor actor, String idempotencyKey, AuthorizationEvaluationRequest request) {
        return evaluate(actor, idempotencyKey, request, null);
    }

    @Transactional
    public AuthorizationDecisionResponse evaluate(
            TenantActor actor,
            String idempotencyKey,
            AuthorizationEvaluationRequest request,
            String agentAssertion) {
        tenantContext.setTenant(actor.tenantId());
        validateIdempotencyKey(idempotencyKey);
        validateContext(request.context());

        String canonicalRequest = canonicalRequest(actor.tenantId(), request);
        String requestHash = CanonicalJson.sha256Hex(canonicalRequest);

        AgentCredentialRecord verifiedCredential = null;
        if (agentAssertion != null && !agentAssertion.isBlank()) {
            verifiedCredential = agentAssertionVerifier.verify(
                    actor.tenantId(), request.agentId(), agentAssertion, requestHash);
        }

        // Strict lock order: supplier row -> mandate row -> bank account row (prevents AB-BA deadlocks).
        boolean supplierActive = repository.lockAndCheckActiveSupplier(actor.tenantId(), request.action().supplierId());
        MandateRecord mandate = mandateRepository.findByIdForUpdate(actor.tenantId(), request.mandateId())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Mandate not found in tenant"));
        if (verifiedCredential == null && !mandate.principalUserId().equals(actor.userId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                    "Only the mandate principal or an authenticated agent credential can request authorization");
        }

        if (!repository.reserveIdempotency(actor.tenantId(), idempotencyKey, requestHash)) {
            AuthorizationDecisionRepository.IdempotencyRecord existing = repository
                    .findIdempotencyForUpdate(actor.tenantId(), idempotencyKey)
                    .orElseThrow(() -> new IllegalStateException("Authorization idempotency record disappeared"));
            if (!requestHash.equals(existing.requestHash())) {
                throw new ResponseStatusException(HttpStatus.CONFLICT,
                        "Idempotency key was reused for another authorization request");
            }
            if (existing.authorizationRequestId() == null) {
                throw new ResponseStatusException(HttpStatus.CONFLICT,
                        "Authorization request with this key is still pending");
            }
            return responseFor(repository.findDecision(actor.tenantId(), existing.authorizationRequestId())
                    .orElseThrow(() -> new IllegalStateException("Idempotent authorization decision was not found")));
        }

        Instant issuedAt = Instant.now().truncatedTo(ChronoUnit.MILLIS);
        Instant expiresAt = issuedAt.plusSeconds(TOKEN_LIFETIME_SECONDS);
        PolicySetRecord activePolicy = policySetRepository.findActiveForTenant(actor.tenantId()).orElse(null);
        BankAccountRecord account = repository.findAccount(actor.tenantId(), request.action().bankAccountId())
                .orElse(null);

        String normalizedInvoiceRef = CanonicalJson.normalizeInvoiceReference(request.action().invoiceReference());
        boolean suspiciousInvoice = CanonicalJson.hasSuspiciousInvoiceCharacters(request.action().invoiceReference());
        boolean duplicateInvoice = !normalizedInvoiceRef.isEmpty()
                && repository.hasDuplicateNormalizedInvoice(
                        actor.tenantId(), request.action().supplierId(), normalizedInvoiceRef);
        BigDecimal rolling24h = repository.supplierRollingSpent(
                actor.tenantId(), request.action().supplierId(),
                request.action().currency(), issuedAt.minus(24, ChronoUnit.HOURS));
        BigDecimal rolling7d = repository.supplierRollingSpent(
                actor.tenantId(), request.action().supplierId(),
                request.action().currency(), issuedAt.minus(7, ChronoUnit.DAYS));
        boolean circuitOpen = repository.isIntegrationUnknownCircuitOpen(
                actor.tenantId(), request.integrationId(), issuedAt.minus(1, ChronoUnit.HOURS), 4, 0.5)
                || !repository.isRailFeedHealthy(actor.tenantId(), request.action().effectiveRail());

        PolicyEvaluationResult evaluation = policyEvaluator.evaluate(new PolicyEvaluationContext(
                actor.tenantId(),
                request,
                mandate,
                repository.isActiveAgent(actor.tenantId(), request.agentId()),
                repository.isActiveIntegration(actor.tenantId(), request.integrationId()),
                circuitOpen,
                supplierActive,
                account,
                repository.totalAllowedAmount(actor.tenantId(), mandate.id()),
                rolling24h,
                rolling7d,
                duplicateInvoice,
                suspiciousInvoice,
                issuedAt,
                activePolicy));

        Map<String, Object> boundEnvelope = boundTransactionEnvelope(
                actor.tenantId(), request, mandate, account,
                evaluation.policySetId(), evaluation.policyVersion(), normalizedInvoiceRef);
        String boundEnvelopeJson = CanonicalJson.canonicalize(objectMapper, boundEnvelope);
        String transactionHash = CanonicalJson.hashPaymentEnvelope(objectMapper, boundEnvelope);

        String decision = evaluation.decision();
        List<String> reasons = evaluation.reasonCodes();
        UUID decisionId = repository.insertDecision(
                actor.tenantId(), actor.userId(), idempotencyKey, requestHash, transactionHash, request,
                normalizedInvoiceRef, boundEnvelopeJson, decision, reasons,
                evaluation.policySetId(), evaluation.policyVersion(), issuedAt);
        if ("REQUIRE_APPROVAL".equals(decision)) {
            repository.insertApprovalRequest(actor.tenantId(), decisionId, transactionHash, expiresAt);
        }

        UUID receiptId = UUID.randomUUID();
        String mandateHash = mandate.signedPayloadJson() == null ? "sha256:" + hash(mandateFacts(mandate))
                : "sha256:" + hash(mandate.signedPayloadJson());
        Map<String, Object> receiptPayload = new TreeMap<>();
        receiptPayload.put("receiptId", receiptId);
        receiptPayload.put("decisionId", decisionId);
        receiptPayload.put("tenantId", actor.tenantId());
        receiptPayload.put("decision", decision);
        receiptPayload.put("reasonCodes", reasons);
        receiptPayload.put("transactionHash", transactionHash);
        receiptPayload.put("mandateId", mandate.id());
        receiptPayload.put("mandateHash", mandateHash);
        long tenantEpoch = repository.tenantRevocationEpoch(actor.tenantId());
        receiptPayload.put("policyVersion", evaluation.policyVersion());
        receiptPayload.put("tenantEpoch", tenantEpoch);
        receiptPayload.put("mandateEpoch", mandate.revocationEpoch());
        if (evaluation.policySetId() != null) {
            receiptPayload.put("policySetId", evaluation.policySetId());
        }
        receiptPayload.put("issuedAt", issuedAt);
        receiptPayload.put("expiresAt", expiresAt);
        String receiptPayloadJson = json(receiptPayload);
        DecisionSigner tenantSigner = signerResolver.resolveForTenant(actor.tenantId());
        String receiptSignature = tenantSigner.sign(receiptPayloadJson.getBytes(StandardCharsets.UTF_8));
        repository.insertReceipt(actor.tenantId(), receiptId, decisionId, decision, transactionHash,
                mandateHash, evaluation.policyVersion(), receiptPayloadJson, receiptSignature,
                tenantSigner.keyId(), issuedAt, expiresAt);

        if ("ALLOW".equals(decision)) {
            repository.insertToken(actor.tenantId(), decisionId, hash(decisionId.toString()), transactionHash,
                    request.integrationId(), expiresAt);
        }
        Map<String, Object> auditPayload = new LinkedHashMap<>();
        auditPayload.put("decision", decision);
        auditPayload.put("mandateId", mandate.id());
        auditPayload.put("transactionHash", transactionHash);
        auditPayload.put("reasonCodes", reasons);
        auditPayload.put("policyVersion", evaluation.policyVersion());
        if (evaluation.policySetId() != null) {
            auditPayload.put("policySetId", evaluation.policySetId());
        }
        if (verifiedCredential != null) {
            auditPayload.put("agentCredentialKeyId", verifiedCredential.keyId());
        }
        auditChainWriter.append(actor.tenantId(), actor.userId(), "AUTHORIZATION_DECIDED", "AUTHORIZATION_REQUEST",
                decisionId, auditPayload);
        return responseFor(repository.findDecision(actor.tenantId(), decisionId)
                .orElseThrow(() -> new IllegalStateException("Authorization decision was not persisted")));
    }

    public boolean canReissueToken(AuthorizationDecisionRepository.StoredDecision stored) {
        DecisionSigner tenantSigner = signerResolver.resolveForTenant(stored.tenantId());
        return "ALLOW".equals(stored.decision()) && tenantSigner.keyId().equals(stored.keyId());
    }

    public String tokenIssuer() {
        return tokenIssuer;
    }

    private AuthorizationDecisionResponse responseFor(AuthorizationDecisionRepository.StoredDecision stored) {
        String token = canReissueToken(stored) ? expectedToken(stored) : null;
        DecisionReceipt receipt = new DecisionReceipt(
                stored.receiptId(), stored.receiptPayload(), stored.receiptSignature(), stored.keyId());
        return new AuthorizationDecisionResponse(
                stored.id(), stored.decision(), stored.reasonCodes(), stored.transactionHash(),
                stored.approvalRequestId(), token, stored.expiresAt(), receipt, stored.issuedAt());
    }

    public String expectedToken(AuthorizationDecisionRepository.StoredDecision stored) {
        DecisionSigner tenantSigner = signerResolver.resolveForTenant(stored.tenantId());
        if (!tenantSigner.keyId().equals(stored.keyId())) {
            throw new IllegalStateException(
                    "Cannot re-sign authorization token with a different active key ID");
        }
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", "EdDSA");
        header.put("typ", "JWT");
        header.put("kid", tenantSigner.keyId());
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", tokenIssuer);
        claims.put("aud", stored.integrationId());
        claims.put("tenant_id", stored.tenantId());
        claims.put("decision_id", stored.id());
        claims.put("transaction_hash", stored.transactionHash());
        claims.put("mandate_id", stored.mandateId());
        claims.put("iat", stored.issuedAt().getEpochSecond());
        claims.put("exp", stored.expiresAt().getEpochSecond());
        claims.put("jti", stored.id());
        if (stored.receiptPayload() != null) {
            for (String[] pair : new String[][] {
                    {"agentId", "agent_id"},
                    {"mandateVersion", "mandate_version"},
                    {"policyVersion", "policy_version"},
                    {"tenantEpoch", "tenant_epoch"},
                    {"mandateEpoch", "mandate_epoch"}
            }) {
                Object val = stored.receiptPayload().get(pair[0]);
                if (val != null) {
                    claims.put(pair[1], val);
                }
            }
        }
        String encodedHeader = base64(json(header).getBytes(StandardCharsets.UTF_8));
        String encodedClaims = base64(json(claims).getBytes(StandardCharsets.UTF_8));
        String signingInput = encodedHeader + "." + encodedClaims;
        return signingInput + "." + tenantSigner.sign(signingInput.getBytes(StandardCharsets.US_ASCII));
    }

    private Map<String, Object> boundTransactionEnvelope(
            UUID tenantId,
            AuthorizationEvaluationRequest request,
            MandateRecord mandate,
            BankAccountRecord account,
            UUID policySetId,
            int policyVersion,
            String normalizedInvoiceRef) {
        Map<String, Object> action = new LinkedHashMap<>();
        action.put("type", request.action().type());
        action.put("supplierId", request.action().supplierId().toString());
        action.put("bankAccountId", request.action().bankAccountId().toString());
        action.put("beneficiaryFingerprint", account == null ? null : account.accountFingerprint());
        action.put("beneficiaryFingerprintKeyId", account == null ? null : account.fingerprintKeyId());
        action.put("beneficiaryAccountVersion", account == null ? null : account.accountVersion());
        action.put("invoiceReference", request.action().invoiceReference());
        action.put("normalizedInvoiceReference", normalizedInvoiceRef);
        action.put("amount", CanonicalJson.canonicalAmount(request.action().amount()));
        action.put("currency", request.action().currency());
        action.put("rail", request.action().effectiveRail());
        action.put("valueDate", request.action().valueDate());
        action.put("feeBearer", request.action().effectiveFeeBearer());
        action.put("businessReference", request.action().businessReference());

        Map<String, Object> envelope = new LinkedHashMap<>();
        envelope.put("schemaVersion", "1");
        envelope.put("tenantId", tenantId.toString());
        envelope.put("agentId", request.agentId().toString());
        envelope.put("mandateId", mandate.id().toString());
        envelope.put("mandateVersion", mandate.version());
        envelope.put("policySetId", policySetId == null ? null : policySetId.toString());
        envelope.put("policyVersion", policyVersion);
        envelope.put("integrationId", request.integrationId());
        envelope.put("action", action);
        envelope.put("context", request.context() == null ? Map.of() : new TreeMap<>(request.context()));
        return envelope;
    }

    private String canonicalRequest(UUID tenantId, AuthorizationEvaluationRequest request) {
        Map<String, Object> canonical = new LinkedHashMap<>();
        canonical.put("tenantId", tenantId.toString());
        canonical.put("agentId", request.agentId().toString());
        canonical.put("mandateId", request.mandateId().toString());
        canonical.put("integrationId", request.integrationId());
        Map<String, Object> action = new LinkedHashMap<>();
        action.put("type", request.action().type());
        action.put("supplierId", request.action().supplierId().toString());
        action.put("bankAccountId", request.action().bankAccountId().toString());
        action.put("invoiceReference", request.action().invoiceReference());
        action.put("amount", CanonicalJson.canonicalAmount(request.action().amount()));
        action.put("currency", request.action().currency());
        action.put("rail", request.action().effectiveRail());
        action.put("valueDate", request.action().valueDate());
        action.put("feeBearer", request.action().effectiveFeeBearer());
        action.put("businessReference", request.action().businessReference());
        canonical.put("action", action);
        canonical.put("context", request.context() == null ? Map.of() : new TreeMap<>(request.context()));
        return CanonicalJson.canonicalize(objectMapper, canonical);
    }

    private static String canonicalAmount(BigDecimal value) {
        return value.stripTrailingZeros().toPlainString();
    }

    private String mandateFacts(MandateRecord mandate) {
        Map<String, Object> facts = new LinkedHashMap<>();
        facts.put("id", mandate.id());
        facts.put("agentId", mandate.agentId());
        facts.put("status", mandate.status());
        facts.put("maxAmount", canonicalAmount(mandate.maxAmount()));
        facts.put("maxPerTransaction", canonicalAmount(mandate.maxPerTransaction()));
        facts.put("currency", mandate.currency());
        facts.put("allowedSupplierIds", mandate.allowedSupplierIds().stream().map(UUID::toString).sorted().toList());
        facts.put("validFrom", mandate.validFrom());
        facts.put("expiresAt", mandate.expiresAt());
        return json(facts);
    }

    private String json(Object value) {
        try {
            return objectMapper.writeValueAsString(value);
        } catch (JsonProcessingException exception) {
            throw new IllegalStateException("Could not serialize authorization data", exception);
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

    private static String base64(byte[] value) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
    }

    private static void validateIdempotencyKey(String key) {
        if (key == null || key.length() < 8 || key.length() > 150) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "Idempotency-Key must contain 8 to 150 characters");
        }
    }

    private static void validateContext(Map<String, String> context) {
        if (context == null) {
            return;
        }
        if (context.size() > 30 || context.entrySet().stream().anyMatch(entry -> entry.getKey() == null
                || entry.getKey().isBlank() || entry.getKey().length() > 100
                || entry.getValue() == null || entry.getValue().length() > 500)) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,
                    "context must contain at most 30 string entries with bounded keys and values");
        }
    }
}
