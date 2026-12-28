package com.trustrail.api.authorization;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.trustrail.api.audit.AuditChainWriter;
import com.trustrail.api.mandate.HumanApproval;
import com.trustrail.api.mandate.MandateRecord;
import com.trustrail.api.mandate.MandateRepository;
import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantContext;
import com.trustrail.api.supplier.BankAccountRecord;
import com.trustrail.api.webauthn.VerifiedWebAuthnAssertion;
import com.trustrail.api.webauthn.WebAuthnChallengeResponse;
import com.trustrail.api.webauthn.WebAuthnService;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class ApprovalService {

    private final ApprovalWorkflowRepository approvalRepository;
    private final AuthorizationDecisionRepository decisionRepository;
    private final MandateRepository mandateRepository;
    private final WebAuthnService webAuthnService;
    private final TenantDecisionSignerResolver signerResolver;
    private final AuthorizationDecisionService authorizationDecisionService;
    private final AuditChainWriter auditChainWriter;
    private final TenantContext tenantContext;
    private final ObjectMapper objectMapper;

    public ApprovalService(
            ApprovalWorkflowRepository approvalRepository,
            AuthorizationDecisionRepository decisionRepository,
            MandateRepository mandateRepository,
            WebAuthnService webAuthnService,
            DecisionSigner signingService,
            AuthorizationDecisionService authorizationDecisionService,
            AuditChainWriter auditChainWriter,
            TenantContext tenantContext,
            ObjectMapper objectMapper) {
        this(approvalRepository, decisionRepository, mandateRepository, webAuthnService,
                TenantDecisionSignerResolver.single(signingService),
                authorizationDecisionService, auditChainWriter, tenantContext, objectMapper);
    }

    @org.springframework.beans.factory.annotation.Autowired
    public ApprovalService(
            ApprovalWorkflowRepository approvalRepository,
            AuthorizationDecisionRepository decisionRepository,
            MandateRepository mandateRepository,
            WebAuthnService webAuthnService,
            TenantDecisionSignerResolver signerResolver,
            AuthorizationDecisionService authorizationDecisionService,
            AuditChainWriter auditChainWriter,
            TenantContext tenantContext,
            ObjectMapper objectMapper) {
        this.approvalRepository = approvalRepository;
        this.decisionRepository = decisionRepository;
        this.mandateRepository = mandateRepository;
        this.webAuthnService = webAuthnService;
        this.signerResolver = signerResolver;
        this.authorizationDecisionService = authorizationDecisionService;
        this.auditChainWriter = auditChainWriter;
        this.tenantContext = tenantContext;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public WebAuthnChallengeResponse startChallenge(
            TenantActor actor, UUID approvalId, String decision) {
        tenantContext.setTenant(actor.tenantId());
        actor.requireAnyRole("ADMIN", "FINANCE");
        ApprovalWorkflowRepository.ApprovalRecord approval = findApproval(actor.tenantId(), approvalId);
        requireIndependentApprover(actor, approval);
        requirePendingApproval(approval);
        if (!"APPROVE".equals(decision) && !"REJECT".equals(decision)) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "decision must be APPROVE or REJECT");
        }
        String payloadHash = challengePayloadHash(approval.id(), approval.transactionHash(), decision);
        WebAuthnChallengeResponse challenge = webAuthnService.startActionApproval(actor, payloadHash);
        approvalRepository.assignApproverAndChallenge(
                actor.tenantId(), approvalId, actor.userId(), challenge.challengeId());
        return challenge;
    }

    @Transactional(readOnly = true)
    public List<ApprovalSummary> listPending(TenantActor actor, int limit) {
        tenantContext.setTenant(actor.tenantId());
        actor.requireAnyRole("ADMIN", "FINANCE");
        int boundedLimit = Math.min(Math.max(limit, 1), 100);
        return approvalRepository.listPending(actor.tenantId(), boundedLimit).stream()
                .map(ApprovalSummary::from)
                .toList();
    }

    @Transactional(readOnly = true)
    public ApprovalSummary get(TenantActor actor, UUID approvalId) {
        tenantContext.setTenant(actor.tenantId());
        actor.requireAnyRole("ADMIN", "FINANCE");
        ApprovalWorkflowRepository.ApprovalRecord approval = approvalRepository.findById(actor.tenantId(), approvalId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Approval request not found"));
        return ApprovalSummary.from(approval);
    }

    @Transactional
    public AuthorizationDecisionResponse approve(TenantActor actor, UUID approvalId, HumanApproval approval) {
        return decide(actor, approvalId, approval, true);
    }

    @Transactional
    public AuthorizationDecisionResponse reject(TenantActor actor, UUID approvalId, HumanApproval approval) {
        return decide(actor, approvalId, approval, false);
    }

    private AuthorizationDecisionResponse decide(
            TenantActor actor, UUID approvalId, HumanApproval humanApproval, boolean approve) {
        tenantContext.setTenant(actor.tenantId());
        actor.requireAnyRole("ADMIN", "FINANCE");
        ApprovalWorkflowRepository.ApprovalRecord approval = findApproval(actor.tenantId(), approvalId);
        requireIndependentApprover(actor, approval);
        if ((approve && "APPROVED".equals(approval.status()))
                || (!approve && "REJECTED".equals(approval.status()))) {
            return decisionRepository.findDecision(actor.tenantId(), approval.authorizationRequestId())
                    .map(this::responseFor)
                    .orElseThrow(() -> new IllegalStateException("Completed approval result was not found"));
        }
        requirePendingApproval(approval);
        if (!approval.requestTransactionHash().equals(approval.transactionHash())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Approval is not bound to the stored transaction");
        }

        UUID challengeId;
        try {
            challengeId = UUID.fromString(humanApproval.challengeId().toString());
        } catch (RuntimeException exception) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "Invalid WebAuthn challengeId");
        }
        if (!challengeId.toString().equals(approval.challengeReference())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "WebAuthn challenge does not match this approval");
        }
        String decision = approve ? "APPROVE" : "REJECT";
        String payloadHash = challengePayloadHash(approval.id(), approval.transactionHash(), decision);
        VerifiedWebAuthnAssertion verified = webAuthnService.verifyActionApproval(
                actor, challengeId, payloadHash, humanApproval.assertion());

        // Strict lock order matching AuthorizationDecisionService: supplier -> mandate -> bank account.
        boolean supplierActive = decisionRepository.lockAndCheckActiveSupplier(actor.tenantId(), approval.supplierId());
        MandateRecord mandate = mandateRepository.findByIdForUpdate(actor.tenantId(), approval.mandateId())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.CONFLICT, "Mandate no longer exists"));
        AuthorizationDecisionRepository.StoredDecision storedDecision = decisionRepository
                .findDecision(actor.tenantId(), approval.authorizationRequestId())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.CONFLICT, "Stored decision missing"));
        com.fasterxml.jackson.databind.JsonNode storedRoot;
        try {
            storedRoot = objectMapper.readTree(storedDecision.actionPayloadJson());
        } catch (JsonProcessingException exception) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Stored authorization payload is invalid");
        }

        if (approve) {
            revalidateAuthorization(actor.tenantId(), approval, mandate, supplierActive, storedRoot);
            approvalRepository.updateAuthorizationOutcome(actor.tenantId(), approval.authorizationRequestId(),
                    "ALLOW", List.of("HUMAN_APPROVED"), "AUTHORIZED");
            approvalRepository.markDecision(actor.tenantId(), approvalId, "APPROVED", actor.userId());
        } else {
            approvalRepository.updateAuthorizationOutcome(actor.tenantId(), approval.authorizationRequestId(),
                    "DENY", List.of("HUMAN_REJECTED"), "REJECTED");
            approvalRepository.markDecision(actor.tenantId(), approvalId, "REJECTED", actor.userId());
        }

        String finalDecision = approve ? "ALLOW" : "DENY";
        List<String> reasonCodes = approve ? List.of("HUMAN_APPROVED") : List.of("HUMAN_REJECTED");
        int policyVersion = storedRoot.path("policyVersion").isIntegralNumber()
                ? storedRoot.path("policyVersion").asInt() : 1;
        String policySetId = storedRoot.path("policySetId").isTextual()
                ? storedRoot.path("policySetId").asText() : null;
        Instant finalReceiptExpiry = issueFinalReceipt(
                actor, approval, mandate, finalDecision, reasonCodes, verified, policySetId, policyVersion);
        if (approve) {
            decisionRepository.insertToken(actor.tenantId(), approval.authorizationRequestId(),
                    hash(approval.authorizationRequestId().toString()), approval.transactionHash(),
                    approval.integrationId(), finalReceiptExpiry);
        }
        auditChainWriter.append(actor.tenantId(), actor.userId(),
                approve ? "AUTHORIZATION_APPROVED" : "AUTHORIZATION_REJECTED",
                "APPROVAL_REQUEST", approvalId,
                Map.of("decisionId", approval.authorizationRequestId(),
                        "transactionHash", approval.transactionHash(),
                        "credentialId", verified.credentialId()));
        return decisionRepository.findDecision(actor.tenantId(), approval.authorizationRequestId())
                .map(this::responseFor)
                .orElseThrow(() -> new IllegalStateException("Final authorization decision was not persisted"));
    }

    private void revalidateAuthorization(
            UUID tenantId,
            ApprovalWorkflowRepository.ApprovalRecord approval,
            MandateRecord mandate,
            boolean supplierActive,
            com.fasterxml.jackson.databind.JsonNode storedRoot) {
        Instant now = Instant.now();
        if (!"ACTIVE".equals(mandate.status()) || mandate.validFrom().isAfter(now)
                || !mandate.expiresAt().isAfter(now)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Mandate is no longer active and valid");
        }
        if (!mandate.agentId().equals(approval.agentId())
                || !mandate.allowedSupplierIds().contains(approval.supplierId())
                || !mandate.currency().equals(approval.currency())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Transaction no longer matches mandate scope");
        }
        if (!supplierActive
                || !decisionRepository.isActiveAgent(tenantId, approval.agentId())
                || !decisionRepository.isActiveIntegration(tenantId, approval.integrationId())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "Agent, supplier, or integration is no longer active");
        }
        if (decisionRepository.isIntegrationUnknownCircuitOpen(
                tenantId, approval.integrationId(), now.minus(1, ChronoUnit.HOURS), 4, 0.5)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "Integration circuit breaker is open due to elevated UNKNOWN execution rate");
        }
        BankAccountRecord account = decisionRepository.findAccount(tenantId, approval.bankAccountId())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.CONFLICT, "Supplier bank account is missing"));
        if (!account.supplierId().equals(approval.supplierId()) || !"ACTIVE".equals(account.status())
                || !"VERIFIED".equals(account.verificationStatus()) || !approval.currency().equals(account.currency())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "Supplier bank account is no longer active and verified for this transaction");
        }
        if (account.activatesAt() != null && account.activatesAt().isAfter(now)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Supplier bank account is still in cooling-off");
        }
        com.fasterxml.jackson.databind.JsonNode actionNode = storedRoot.path("action");
        String boundFingerprint = actionNode.path("beneficiaryFingerprint").asText(null);
        String boundKeyId = actionNode.path("beneficiaryFingerprintKeyId").asText(null);
        if (boundFingerprint == null || !boundFingerprint.equals(account.accountFingerprint())
                || boundKeyId == null || !boundKeyId.equals(account.fingerprintKeyId())
                || !actionNode.path("beneficiaryAccountVersion").isIntegralNumber()
                || actionNode.path("beneficiaryAccountVersion").asInt() != account.accountVersion()
                || !storedRoot.path("mandateVersion").isIntegralNumber()
                || storedRoot.path("mandateVersion").asInt() != mandate.version()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "Beneficiary fingerprint, account version, or mandate version changed after request");
        }
        String normalizedInvoice = CanonicalJson.normalizeInvoiceReference(approval.invoiceReference());
        if (normalizedInvoice.isEmpty()
                || decisionRepository.hasDuplicateNormalizedInvoice(tenantId, approval.supplierId(), normalizedInvoice)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "A matching invoice has already been authorized or executed");
        }
        if (approval.amount().compareTo(mandate.maxPerTransaction()) > 0
                || approval.amount().compareTo(mandate.maxAmount()) > 0
                || decisionRepository.totalAllowedAmount(tenantId, mandate.id())
                        .add(approval.amount()).compareTo(mandate.maxAmount()) > 0) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Transaction exceeds the remaining mandate limit");
        }
    }

    private Instant issueFinalReceipt(
            TenantActor actor,
            ApprovalWorkflowRepository.ApprovalRecord approval,
            MandateRecord mandate,
            String decision,
            List<String> reasonCodes,
            VerifiedWebAuthnAssertion verified,
            String policySetId,
            int policyVersion) {
        Instant issuedAt = Instant.now().truncatedTo(ChronoUnit.MILLIS);
        Instant expiresAt = issuedAt.plusSeconds(300);
        UUID receiptId = UUID.randomUUID();
        String mandateHash = "sha256:" + hash(mandate.signedPayloadJson() == null
                ? mandateFacts(mandate) : mandate.signedPayloadJson());
        Map<String, Object> payload = new TreeMap<>();
        payload.put("receiptId", receiptId);
        payload.put("decisionId", approval.authorizationRequestId());
        payload.put("tenantId", actor.tenantId());
        payload.put("decision", decision);
        payload.put("reasonCodes", reasonCodes);
        payload.put("transactionHash", approval.transactionHash());
        payload.put("mandateId", mandate.id());
        payload.put("mandateHash", mandateHash);
        long tenantEpoch = decisionRepository.tenantRevocationEpoch(actor.tenantId());
        payload.put("policyVersion", policyVersion);
        payload.put("tenantEpoch", tenantEpoch);
        payload.put("mandateEpoch", mandate.revocationEpoch());
        if (policySetId != null) {
            payload.put("policySetId", policySetId);
        }
        payload.put("issuedAt", issuedAt);
        payload.put("expiresAt", expiresAt);
        payload.put("approvedBy", actor.userId());
        payload.put("approvalId", approval.id());
        payload.put("credentialId", verified.credentialId());
        String payloadJson = json(payload);
        DecisionSigner tenantSigner = signerResolver.resolveForTenant(actor.tenantId());
        decisionRepository.insertReceipt(actor.tenantId(), receiptId, approval.authorizationRequestId(),
                decision, approval.transactionHash(), mandateHash, policyVersion, payloadJson,
                tenantSigner.sign(payloadJson.getBytes(StandardCharsets.UTF_8)),
                tenantSigner.keyId(), issuedAt, expiresAt);
        return expiresAt;
    }

    private AuthorizationDecisionResponse responseFor(AuthorizationDecisionRepository.StoredDecision decision) {
        String token = authorizationDecisionService.canReissueToken(decision)
                ? authorizationDecisionService.expectedToken(decision) : null;
        DecisionReceipt receipt = new DecisionReceipt(
                decision.receiptId(), decision.receiptPayload(), decision.receiptSignature(), decision.keyId());
        return new AuthorizationDecisionResponse(decision.id(), decision.decision(), decision.reasonCodes(),
                decision.transactionHash(), decision.approvalRequestId(), token,
                decision.expiresAt(), receipt, decision.issuedAt());
    }

    private ApprovalWorkflowRepository.ApprovalRecord findApproval(UUID tenantId, UUID approvalId) {
        return approvalRepository.findForUpdate(tenantId, approvalId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Approval request not found"));
    }

    private static void requirePendingApproval(ApprovalWorkflowRepository.ApprovalRecord approval) {
        if (!"PENDING".equals(approval.status())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Approval request is no longer pending");
        }
        if (!approval.expiresAt().isAfter(Instant.now())) {
            throw new ResponseStatusException(
                    HttpStatus.CONFLICT, "Approval request has expired and can no longer be approved");
        }
    }

    private static void requireIndependentApprover(
            TenantActor actor, ApprovalWorkflowRepository.ApprovalRecord approval) {
        if (approval.requestedBy() == null || approval.requestedBy().equals(actor.userId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "The transaction requester cannot approve it");
        }
        if (approval.assignedApproverId() != null && !approval.assignedApproverId().equals(actor.userId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Approval is assigned to another user");
        }
    }

    private static String challengePayloadHash(UUID approvalId, String transactionHash, String decision) {
        return hash(approvalId + ":" + transactionHash + ":" + decision);
    }

    private static String hash(String value) {
        try {
            return java.util.HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }

    private String mandateFacts(MandateRecord mandate) {
        Map<String, Object> facts = new LinkedHashMap<>();
        facts.put("id", mandate.id());
        facts.put("agentId", mandate.agentId());
        facts.put("status", mandate.status());
        facts.put("maxAmount", mandate.maxAmount());
        facts.put("maxPerTransaction", mandate.maxPerTransaction());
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
            throw new IllegalStateException("Could not serialize approval evidence", exception);
        }
    }
}
