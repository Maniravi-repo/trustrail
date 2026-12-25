package com.trustrail.api.mandate;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

import com.trustrail.api.audit.AuditChainWriter;
import org.springframework.stereotype.Repository;

@Repository
public class MandateAuditRepository {

    private final AuditChainWriter auditChainWriter;

    public MandateAuditRepository(AuditChainWriter auditChainWriter) {
        this.auditChainWriter = auditChainWriter;
    }

    public void created(UUID tenantId, UUID actorId, MandateRecord mandate) {
        auditChainWriter.append(tenantId, actorId, "MANDATE_CREATED", "MANDATE", mandate.id(), payload(mandate));
    }

    public void submitted(UUID tenantId, UUID actorId, MandateRecord mandate) {
        auditChainWriter.append(tenantId, actorId, "MANDATE_SUBMITTED", "MANDATE", mandate.id(), payload(mandate));
    }

    public void approved(UUID tenantId, UUID actorId, MandateRecord mandate) {
        Map<String, Object> event = payload(mandate);
        event.put("approvedBy", mandate.approvedBy());
        event.put("signingKeyId", mandate.signingKeyId());
        auditChainWriter.append(tenantId, actorId, "MANDATE_APPROVED", "MANDATE", mandate.id(), event);
    }

    public void revoked(UUID tenantId, UUID actorId, MandateRecord mandate) {
        auditChainWriter.append(tenantId, actorId, "MANDATE_REVOKED", "MANDATE", mandate.id(), payload(mandate));
    }

    private static Map<String, Object> payload(MandateRecord mandate) {
        Map<String, Object> event = new LinkedHashMap<>();
        event.put("mandateKey", mandate.mandateKey());
        event.put("agentId", mandate.agentId());
        event.put("actionType", mandate.actionType().name());
        event.put("maxAmount", mandate.maxAmount());
        event.put("maxPerTransaction", mandate.maxPerTransaction());
        event.put("currency", mandate.currency());
        event.put("allowedSupplierIds", mandate.allowedSupplierIds());
        event.put("status", mandate.status());
        return event;
    }
}
