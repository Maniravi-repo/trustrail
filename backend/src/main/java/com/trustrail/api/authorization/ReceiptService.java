package com.trustrail.api.authorization;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantContext;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class ReceiptService {

    private final ReceiptRepository receiptRepository;
    private final SigningKeyRepository signingKeyRepository;
    private final TenantContext tenantContext;
    private final ObjectMapper objectMapper;

    public ReceiptService(
            ReceiptRepository receiptRepository,
            SigningKeyRepository signingKeyRepository,
            TenantContext tenantContext,
            ObjectMapper objectMapper) {
        this.receiptRepository = receiptRepository;
        this.signingKeyRepository = signingKeyRepository;
        this.tenantContext = tenantContext;
        this.objectMapper = objectMapper;
    }

    @Transactional(readOnly = true)
    public DecisionReceipt get(TenantActor actor, UUID receiptId) {
        tenantContext.setTenant(actor.tenantId());
        return receiptRepository.find(actor.tenantId(), receiptId)
                .map(ReceiptRepository.ReceiptRecord::receipt)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Receipt not found in tenant"));
    }

    @Transactional(readOnly = true)
    public ReceiptVerificationResponse verify(TenantActor actor, UUID receiptId) {
        tenantContext.setTenant(actor.tenantId());
        ReceiptRepository.ReceiptRecord record = receiptRepository.find(actor.tenantId(), receiptId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Receipt not found in tenant"));
        DecisionReceipt receipt = record.receipt();
        SigningKeyRepository.SigningKeyRecord key = signingKeyRepository.findByKeyId(receipt.keyId()).orElse(null);
        if (key == null) {
            return new ReceiptVerificationResponse(receiptId, false, receipt.keyId(), "SIGNING_KEY_NOT_FOUND");
        }
        boolean payloadMatches = receiptId.equals(uuidValue(receipt.payload().get("receiptId")))
                && record.decisionId().equals(uuidValue(receipt.payload().get("decisionId")))
                && record.tenantId().equals(uuidValue(receipt.payload().get("tenantId")))
                && record.decision().equals(receipt.payload().get("decision"))
                && record.transactionHash().equals(receipt.payload().get("transactionHash"));
        boolean signatureValid = payloadMatches && DecisionSigningService.verifyEd25519(
                key.publicKeyX509Base64(),
                canonicalJson(receipt.payload()).getBytes(StandardCharsets.UTF_8),
                receipt.signature());
        return new ReceiptVerificationResponse(receiptId, signatureValid, receipt.keyId(),
                signatureValid ? "VALID" : "INVALID_SIGNATURE_OR_PAYLOAD");
    }

    public ReceiptSigningKeyResponse key(String keyId) {
        return signingKeyRepository.findByKeyId(keyId)
                .map(record -> new ReceiptSigningKeyResponse(record.keyId(), record.algorithm(),
                        record.publicKeyX509Base64(), record.createdAt(), record.retiredAt()))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Signing key not found"));
    }

    private String canonicalJson(Map<String, Object> payload) {
        try {
            return objectMapper.writeValueAsString(new TreeMap<>(payload));
        } catch (JsonProcessingException exception) {
            throw new IllegalStateException("Could not canonicalize receipt payload", exception);
        }
    }

    private static UUID uuidValue(Object value) {
        try {
            return UUID.fromString(String.valueOf(value));
        } catch (RuntimeException exception) {
            return null;
        }
    }
}
