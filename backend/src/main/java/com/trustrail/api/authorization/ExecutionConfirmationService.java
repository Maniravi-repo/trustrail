package com.trustrail.api.authorization;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.trustrail.api.audit.AuditChainWriter;
import com.trustrail.api.security.IntegrationActor;
import com.trustrail.api.security.TenantContext;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class ExecutionConfirmationService {

    private final ExecutionRepository executionRepository;
    private final AuthorizationDecisionRepository decisionRepository;
    private final IntegrationClientRepository integrationRepository;
    private final AuditChainWriter auditChainWriter;
    private final TenantContext tenantContext;
    private final ObjectMapper objectMapper;

    public ExecutionConfirmationService(
            ExecutionRepository executionRepository,
            AuthorizationDecisionRepository decisionRepository,
            IntegrationClientRepository integrationRepository,
            AuditChainWriter auditChainWriter,
            TenantContext tenantContext,
            ObjectMapper objectMapper) {
        this.executionRepository = executionRepository;
        this.decisionRepository = decisionRepository;
        this.integrationRepository = integrationRepository;
        this.auditChainWriter = auditChainWriter;
        this.tenantContext = tenantContext;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public ExecutionReceiptResponse confirm(
            IntegrationActor actor, String idempotencyKey, ExecutionConfirmationRequest request) {
        tenantContext.setTenant(actor.tenantId());
        validateIdempotencyKey(idempotencyKey);
        String evidenceJson = canonicalEvidence(request.evidence());
        String requestHash = hash(request.decisionId() + "\n" + request.executionReference() + "\n"
                + request.executionStatus() + "\n" + evidenceJson);
        if (!executionRepository.reserveIdempotency(actor.tenantId(), actor.integrationId(), idempotencyKey, requestHash)) {
            ExecutionRepository.ConfirmationIdempotencyRecord existing = executionRepository
                    .findIdempotencyForUpdate(actor.tenantId(), actor.integrationId(), idempotencyKey)
                    .orElseThrow(() -> new IllegalStateException("Execution confirmation idempotency record disappeared"));
            if (!requestHash.equals(existing.requestHash())) {
                throw new ResponseStatusException(HttpStatus.CONFLICT,
                        "Idempotency key was reused for another execution confirmation");
            }
            if (existing.executionReceiptId() == null) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "Execution confirmation is still pending");
            }
            return executionRepository.find(actor.tenantId(), existing.executionReceiptId())
                    .orElseThrow(() -> new IllegalStateException("Idempotent execution receipt was not found"));
        }

        if (!decisionRepository.isActiveIntegration(actor.tenantId(), actor.clientId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Integration client is suspended");
        }
        AuthorizationDecisionRepository.StoredDecision decision = decisionRepository
                .findDecision(actor.tenantId(), request.decisionId())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Authorization decision not found"));
        if (!"ALLOW".equals(decision.decision()) || !actor.clientId().equals(decision.integrationId())
                || !executionRepository.isConsumedBy(actor.tenantId(), request.decisionId(), actor.clientId())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "Decision must be consumed by this integration before execution can be confirmed");
        }

        // F-13: Allow an audited transition from UNKNOWN -> SUCCEEDED or FAILED on the same executionReference.
        UUID executionReceiptId;
        var unknownExisting = !"UNKNOWN".equals(request.executionStatus())
                ? executionRepository.findUnknownReceiptIdForUpdate(
                        actor.tenantId(), request.decisionId(), request.executionReference())
                : java.util.Optional.<UUID>empty();
        if (unknownExisting.isPresent()) {
            executionReceiptId = unknownExisting.get();
            executionRepository.transitionUnknownStatus(
                    actor.tenantId(), executionReceiptId, request.executionStatus(), evidenceJson);
        } else {
            try {
                executionReceiptId = executionRepository.insert(actor.tenantId(), request.decisionId(),
                        decision.receiptId(), request.executionReference(), request.executionStatus(), evidenceJson);
            } catch (DuplicateKeyException exception) {
                throw new ResponseStatusException(HttpStatus.CONFLICT,
                        "executionReference is already recorded in this tenant");
            }
        }
        executionRepository.updateRequestStatus(actor.tenantId(), request.decisionId(), request.executionStatus());
        executionRepository.completeIdempotency(actor.tenantId(), actor.integrationId(), idempotencyKey,
                executionReceiptId);
        auditChainWriter.appendIntegration(actor.tenantId(), actor.integrationId(), "EXECUTION_CONFIRMED",
                "EXECUTION_RECEIPT", executionReceiptId,
                Map.of("decisionId", request.decisionId(), "executionReference", request.executionReference(),
                        "executionStatus", request.executionStatus()));
        return executionRepository.find(actor.tenantId(), executionReceiptId)
                .orElseThrow(() -> new IllegalStateException("Execution receipt was not persisted"));
    }

    private String canonicalEvidence(JsonNode evidence) {
        if (evidence == null || evidence.isNull()) {
            return "{}";
        }
        if (!evidence.isObject() || evidence.toString().length() > 20_000) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,
                    "evidence must be an object no larger than 20000 characters");
        }
        try {
            return objectMapper.writeValueAsString(canonicalNode(evidence));
        } catch (JsonProcessingException exception) {
            throw new IllegalStateException("Could not serialize execution evidence", exception);
        }
    }

    private Object canonicalNode(JsonNode node) {
        if (node.isObject()) {
            Map<String, Object> values = new TreeMap<>();
            node.fields().forEachRemaining(entry -> values.put(entry.getKey(), canonicalNode(entry.getValue())));
            return values;
        }
        if (node.isArray()) {
            List<Object> values = new ArrayList<>();
            node.forEach(item -> values.add(canonicalNode(item)));
            return values;
        }
        return node;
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
