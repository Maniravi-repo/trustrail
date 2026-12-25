package com.trustrail.api.agent;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

import com.trustrail.api.audit.AuditChainWriter;
import org.springframework.stereotype.Repository;

@Repository
public class AgentAuditRepository {

    private final AuditChainWriter auditChainWriter;

    public AgentAuditRepository(AuditChainWriter auditChainWriter) {
        this.auditChainWriter = auditChainWriter;
    }

    public void append(UUID tenantId, UUID actorId, String eventType, AgentRecord agent) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("agentKey", agent.agentKey());
        payload.put("environment", agent.environment().name());
        payload.put("ownerUserId", agent.ownerUserId());
        payload.put("status", agent.status().name());
        auditChainWriter.append(tenantId, actorId, eventType, "AGENT", agent.id(), payload);
    }
}
