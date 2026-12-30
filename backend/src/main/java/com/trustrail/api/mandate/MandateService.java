package com.trustrail.api.mandate;

import java.math.BigDecimal;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.trustrail.api.security.GatewayRevocationPushService;
import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantContext;
import com.trustrail.api.webauthn.VerifiedWebAuthnAssertion;
import com.trustrail.api.webauthn.WebAuthnChallengeResponse;
import com.trustrail.api.webauthn.WebAuthnService;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class MandateService {

    private final MandateRepository mandateRepository;
    private final MandateIdempotencyRepository idempotencyRepository;
    private final MandateAuditRepository auditRepository;
    private final WebAuthnService webAuthnService;
    private final GatewayRevocationPushService revocationPushService;
    private final TenantContext tenantContext;
    private final ObjectMapper objectMapper;

    public MandateService(
            MandateRepository mandateRepository,
            MandateIdempotencyRepository idempotencyRepository,
            MandateAuditRepository auditRepository,
            WebAuthnService webAuthnService,
            GatewayRevocationPushService revocationPushService,
            TenantContext tenantContext,
            ObjectMapper objectMapper) {
        this.mandateRepository = mandateRepository;
        this.idempotencyRepository = idempotencyRepository;
        this.auditRepository = auditRepository;
        this.webAuthnService = webAuthnService;
        this.revocationPushService = revocationPushService;
        this.tenantContext = tenantContext;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public MandateResponse create(TenantActor actor, String idempotencyKey, MandateCreateRequest request) {
        tenantContext.setTenant(actor.tenantId());
        validateIdempotencyKey(idempotencyKey);
        String requestHash = requestHash(request);
        if (!idempotencyRepository.reserve(actor.tenantId(), idempotencyKey, requestHash)) {
            MandateIdempotencyRecord existing = idempotencyRepository.findForUpdate(actor.tenantId(), idempotencyKey)
                    .orElseThrow(() -> new IllegalStateException("Mandate idempotency record disappeared"));
            if (!requestHash.equals(existing.requestHash())) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "Idempotency key was reused for another mandate");
            }
            if (existing.mandateId() == null) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "Mandate creation with this key is still pending");
            }
            return MandateResponse.from(mandateRepository.findById(actor.tenantId(), existing.mandateId())
                    .orElseThrow(() -> new IllegalStateException("Idempotent mandate was not found")));
        }

        validateRequest(request);
        if (!mandateRepository.isActiveAgent(actor.tenantId(), request.agentId())) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "agentId must identify an active agent in this tenant");
        }
        long activeSuppliers = mandateRepository.countActiveSuppliers(actor.tenantId(), request.allowedSupplierIds());
        if (activeSuppliers != request.allowedSupplierIds().stream().distinct().count()) {
            throw new ResponseStatusException(
                    HttpStatus.UNPROCESSABLE_ENTITY, "Every allowed supplier must be active in this tenant");
        }

        String mandateKey = "mandate_" + UUID.randomUUID().toString().replace("-", "");
        String supplierScopeJson = toJson(Map.of("allowedSupplierIds", sortedSupplierIds(request.allowedSupplierIds())));
        Map<String, Object> constraints = new LinkedHashMap<>();
        if (request.humanApprovalAbove() != null) {
            constraints.put("humanApprovalAbove", request.humanApprovalAbove());
        }
        MandateRecord created = mandateRepository.insert(
                actor.tenantId(), mandateKey, request, supplierScopeJson, toJson(constraints), actor.userId());
        idempotencyRepository.linkMandate(actor.tenantId(), idempotencyKey, created.id());
        auditRepository.created(actor.tenantId(), actor.userId(), created);
        return MandateResponse.from(created);
    }

    @Transactional(readOnly = true)
    public List<MandateResponse> list(TenantActor actor) {
        tenantContext.setTenant(actor.tenantId());
        return mandateRepository.list(actor.tenantId()).stream()
                .map(MandateResponse::from)
                .toList();
    }

    @Transactional(readOnly = true)
    public MandateResponse get(TenantActor actor, UUID mandateId) {
        tenantContext.setTenant(actor.tenantId());
        return mandateRepository.findById(actor.tenantId(), mandateId)
                .map(MandateResponse::from)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Mandate not found in tenant"));
    }

    @Transactional
    public MandateResponse submit(TenantActor actor, UUID mandateId) {
        tenantContext.setTenant(actor.tenantId());
        MandateRecord mandate = findForUpdate(actor.tenantId(), mandateId);
        if ("PENDING_APPROVAL".equals(mandate.status())) {
            return MandateResponse.from(mandate);
        }
        if (!"DRAFT".equals(mandate.status())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Only a draft mandate can be submitted");
        }
        if (!mandateRepository.isActiveAgent(actor.tenantId(), mandate.agentId())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "The mandate agent is not active");
        }
        long activeSuppliers = mandateRepository.countActiveSuppliers(actor.tenantId(), mandate.allowedSupplierIds());
        if (activeSuppliers != mandate.allowedSupplierIds().size()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Every allowed supplier must still be active");
        }
        MandateRecord submitted = mandateRepository.updateStatus(actor.tenantId(), mandateId, "PENDING_APPROVAL");
        auditRepository.submitted(actor.tenantId(), actor.userId(), submitted);
        return MandateResponse.from(submitted);
    }

    @Transactional
    public WebAuthnChallengeResponse startApproval(TenantActor actor, UUID mandateId) {
        tenantContext.setTenant(actor.tenantId());
        MandateRecord mandate = findForUpdate(actor.tenantId(), mandateId);
        requirePendingAndIndependent(mandate, actor);
        String signedPayload = signedPayloadJson(mandate);
        return webAuthnService.startMandateApproval(actor, mandateId, sha256(signedPayload));
    }

    @Transactional
    public MandateResponse approve(TenantActor actor, UUID mandateId, HumanApproval approval) {
        tenantContext.setTenant(actor.tenantId());
        MandateRecord mandate = findForUpdate(actor.tenantId(), mandateId);
        requirePendingAndIndependent(mandate, actor);
        if (!mandate.expiresAt().isAfter(Instant.now())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "An expired mandate cannot be approved");
        }
        if (!mandateRepository.isActiveAgent(actor.tenantId(), mandate.agentId())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "The mandate agent is no longer active");
        }
        long activeSuppliers = mandateRepository.countActiveSuppliers(actor.tenantId(), mandate.allowedSupplierIds());
        if (activeSuppliers != mandate.allowedSupplierIds().size()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Every allowed supplier must still be active");
        }
        String signedPayload = signedPayloadJson(mandate);
        String payloadHash = sha256(signedPayload);
        VerifiedWebAuthnAssertion assertion = webAuthnService.verifyMandateApproval(
                actor, mandateId, approval.challengeId(), payloadHash, approval.assertion());
        MandateRecord approved = mandateRepository.activate(
                actor.tenantId(), mandateId, actor.userId(), signedPayload,
                signatureEnvelope(assertion), assertion.credentialId());
        auditRepository.approved(actor.tenantId(), actor.userId(), approved);
        return MandateResponse.from(approved);
    }

    @Transactional
    public MandateResponse revoke(TenantActor actor, UUID mandateId) {
        tenantContext.setTenant(actor.tenantId());
        MandateRecord mandate = findForUpdate(actor.tenantId(), mandateId);
        if ("REVOKED".equals(mandate.status())) {
            return MandateResponse.from(mandate);
        }
        if (!"ACTIVE".equals(mandate.status())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Only an active mandate can be revoked");
        }
        MandateRecord revoked = mandateRepository.updateStatus(actor.tenantId(), mandateId, "REVOKED");
        auditRepository.revoked(actor.tenantId(), actor.userId(), revoked);
        if (revocationPushService != null) {
            long tenantEpoch = mandateRepository.tenantRevocationEpoch(actor.tenantId());
            revocationPushService.pushRevocation(
                    actor.tenantId(), tenantEpoch, mandateId.toString(), revoked.revocationEpoch());
        }
        return MandateResponse.from(revoked);
    }

    private static void validateIdempotencyKey(String idempotencyKey) {
        if (idempotencyKey == null || idempotencyKey.length() < 8 || idempotencyKey.length() > 150) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Idempotency-Key must contain 8 to 150 characters");
        }
    }

    private void validateRequest(MandateCreateRequest request) {
        if (request.maxPerTransaction().compareTo(request.maxAmount()) > 0) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,
                    "maxPerTransaction cannot exceed maxAmount");
        }
        if (request.humanApprovalAbove() != null
                && request.humanApprovalAbove().compareTo(request.maxAmount()) > 0) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,
                    "humanApprovalAbove cannot exceed maxAmount");
        }
        if (!request.expiresAt().isAfter(request.validFrom()) || !request.expiresAt().isAfter(Instant.now())) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,
                    "expiresAt must be in the future and after validFrom");
        }
        if (request.allowedSupplierIds().stream().distinct().count() != request.allowedSupplierIds().size()) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "allowedSupplierIds must be unique");
        }
    }

    private MandateRecord findForUpdate(UUID tenantId, UUID mandateId) {
        return mandateRepository.findByIdForUpdate(tenantId, mandateId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Mandate not found in tenant"));
    }

    private static void requirePendingAndIndependent(MandateRecord mandate, TenantActor actor) {
        if (!"PENDING_APPROVAL".equals(mandate.status())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Only a pending mandate can be approved");
        }
        if (mandate.createdBy().equals(actor.userId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "A mandate creator cannot approve their own mandate");
        }
    }

    private String requestHash(MandateCreateRequest request) {
        Map<String, Object> canonical = new LinkedHashMap<>();
        canonical.put("agentId", request.agentId());
        canonical.put("actionType", request.actionType().name());
        canonical.put("currency", request.currency());
        canonical.put("maxAmount", request.maxAmount().stripTrailingZeros());
        canonical.put("maxPerTransaction", request.maxPerTransaction().stripTrailingZeros());
        canonical.put("allowedSupplierIds", sortedSupplierIds(request.allowedSupplierIds()));
        canonical.put("humanApprovalAbove", request.humanApprovalAbove() == null
                ? null
                : request.humanApprovalAbove().stripTrailingZeros());
        canonical.put("validFrom", request.validFrom());
        canonical.put("expiresAt", request.expiresAt());
        return sha256(toJson(canonical));
    }

    private String signedPayloadJson(MandateRecord mandate) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("tenantId", mandate.tenantId());
        payload.put("mandateId", mandate.id());
        payload.put("mandateKey", mandate.mandateKey());
        payload.put("agentId", mandate.agentId());
        payload.put("principalUserId", mandate.principalUserId());
        payload.put("actionType", mandate.actionType().name());
        payload.put("maxAmount", mandate.maxAmount());
        payload.put("maxPerTransaction", mandate.maxPerTransaction());
        payload.put("currency", mandate.currency());
        payload.put("allowedSupplierIds", sortedSupplierIds(mandate.allowedSupplierIds()));
        payload.put("humanApprovalAbove", mandate.humanApprovalAbove());
        payload.put("validFrom", mandate.validFrom());
        payload.put("expiresAt", mandate.expiresAt());
        payload.put("createdBy", mandate.createdBy());
        payload.put("createdAt", mandate.createdAt());
        return toJson(payload);
    }

    private List<String> sortedSupplierIds(List<UUID> supplierIds) {
        List<String> ids = new ArrayList<>(supplierIds.stream().map(UUID::toString).toList());
        ids.sort(Comparator.naturalOrder());
        return ids;
    }

    private String toJson(Object value) {
        try {
            return objectMapper.writeValueAsString(value);
        } catch (JsonProcessingException exception) {
            throw new IllegalStateException("Could not serialize mandate data", exception);
        }
    }

    private String signatureEnvelope(VerifiedWebAuthnAssertion assertion) {
        Map<String, Object> envelope = new LinkedHashMap<>();
        envelope.put("challengeId", assertion.challengeId());
        try {
            envelope.put("assertion", objectMapper.readTree(assertion.assertionJson()));
        } catch (JsonProcessingException exception) {
            throw new IllegalStateException("Could not serialize the verified WebAuthn assertion", exception);
        }
        return toJson(envelope);
    }

    private static String sha256(String value) {
        try {
            byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(ByteBuffer.allocate(Integer.BYTES).putInt(bytes.length).array());
            digest.update(bytes);
            return java.util.HexFormat.of().formatHex(digest.digest());
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }
}
