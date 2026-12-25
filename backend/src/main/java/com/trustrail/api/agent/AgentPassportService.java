package com.trustrail.api.agent;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantContext;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class AgentPassportService {

    private final AgentPassportRepository agentRepository;
    private final AgentCredentialRepository credentialRepository;
    private final AgentAuditRepository auditRepository;
    private final TenantContext tenantContext;

    public AgentPassportService(
            AgentPassportRepository agentRepository,
            AgentCredentialRepository credentialRepository,
            AgentAuditRepository auditRepository,
            TenantContext tenantContext) {
        this.agentRepository = agentRepository;
        this.credentialRepository = credentialRepository;
        this.auditRepository = auditRepository;
        this.tenantContext = tenantContext;
    }

    @Transactional
    public AgentResponse register(TenantActor actor, AgentCreateRequest request) {
        tenantContext.setTenant(actor.tenantId());
        if (!agentRepository.isActiveOwner(actor.tenantId(), request.ownerUserId())) {
            throw new ResponseStatusException(
                    HttpStatus.UNPROCESSABLE_ENTITY, "ownerUserId must identify an active user in this tenant");
        }

        AgentRecord created;
        try {
            created = agentRepository.insert(actor.tenantId(), request);
        } catch (DataIntegrityViolationException exception) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Agent key already exists in this tenant");
        }
        auditRepository.append(actor.tenantId(), actor.userId(), "AGENT_REGISTERED", created);
        return AgentResponse.from(created);
    }

    @Transactional(readOnly = true)
    public List<AgentResponse> list(TenantActor actor) {
        tenantContext.setTenant(actor.tenantId());
        return agentRepository.findAll(actor.tenantId()).stream().map(AgentResponse::from).toList();
    }

    @Transactional
    public AgentResponse suspend(TenantActor actor, UUID agentId) {
        return changeStatus(actor, agentId, AgentStatus.SUSPENDED);
    }

    @Transactional
    public AgentResponse revoke(TenantActor actor, UUID agentId) {
        return changeStatus(actor, agentId, AgentStatus.REVOKED);
    }

    private AgentResponse changeStatus(TenantActor actor, UUID agentId, AgentStatus targetStatus) {
        tenantContext.setTenant(actor.tenantId());
        AgentRecord current = agentRepository.findByIdForUpdate(actor.tenantId(), agentId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Agent not found in tenant"));

        if (current.status() == targetStatus) {
            return AgentResponse.from(current);
        }
        if (targetStatus == AgentStatus.SUSPENDED && current.status() == AgentStatus.REVOKED) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "A revoked agent cannot be suspended");
        }

        Timestamp revokedAt = targetStatus == AgentStatus.REVOKED ? Timestamp.from(Instant.now()) : null;
        AgentRecord updated = agentRepository.updateStatus(actor.tenantId(), agentId, targetStatus, revokedAt);
        if (targetStatus == AgentStatus.REVOKED) {
            credentialRepository.revokeAllForAgent(actor.tenantId(), agentId);
        }
        String eventType = targetStatus == AgentStatus.SUSPENDED ? "AGENT_SUSPENDED" : "AGENT_REVOKED";
        auditRepository.append(actor.tenantId(), actor.userId(), eventType, updated);
        return AgentResponse.from(updated);
    }
}
