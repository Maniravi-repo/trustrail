package com.trustrail.api.agent;

import java.security.KeyFactory;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.trustrail.api.audit.AuditChainWriter;
import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantContext;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class AgentCredentialService {

    private final AgentPassportRepository agentRepository;
    private final AgentCredentialRepository credentialRepository;
    private final AuditChainWriter auditChainWriter;
    private final TenantContext tenantContext;

    public AgentCredentialService(
            AgentPassportRepository agentRepository,
            AgentCredentialRepository credentialRepository,
            AuditChainWriter auditChainWriter,
            TenantContext tenantContext) {
        this.agentRepository = agentRepository;
        this.credentialRepository = credentialRepository;
        this.auditChainWriter = auditChainWriter;
        this.tenantContext = tenantContext;
    }

    @Transactional
    public AgentCredentialResponse register(
            TenantActor actor, UUID agentId, AgentCredentialCreateRequest request) {
        return createInternal(actor, agentId, request, false);
    }

    @Transactional
    public AgentCredentialResponse rotate(
            TenantActor actor, UUID agentId, AgentCredentialCreateRequest request) {
        return createInternal(actor, agentId, request, true);
    }

    @Transactional(readOnly = true)
    public List<AgentCredentialResponse> list(TenantActor actor, UUID agentId) {
        tenantContext.setTenant(actor.tenantId());
        return credentialRepository.listByAgent(actor.tenantId(), agentId).stream()
                .map(AgentCredentialResponse::from)
                .toList();
    }

    private AgentCredentialResponse createInternal(
            TenantActor actor, UUID agentId, AgentCredentialCreateRequest request, boolean rotateExisting) {
        tenantContext.setTenant(actor.tenantId());
        actor.requireAnyRole("ADMIN", "FINANCE");
        AgentRecord agent = agentRepository.findByIdForUpdate(actor.tenantId(), agentId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Agent not found in tenant"));
        if (agent.status() == AgentStatus.REVOKED) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "A revoked agent cannot receive credentials");
        }
        if (request.expiresAt() != null && !request.expiresAt().isAfter(Instant.now())) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "expiresAt must be in the future");
        }
        validatePublicKey(request.publicKeyX509Base64());

        if (rotateExisting) {
            credentialRepository.markActiveRotated(actor.tenantId(), agentId);
        }
        AgentCredentialRecord created = credentialRepository.insert(
                actor.tenantId(), agentId, request.credentialType(), request.keyId(),
                request.publicKeyX509Base64(), request.expiresAt());
        auditChainWriter.append(actor.tenantId(), actor.userId(),
                rotateExisting ? "AGENT_CREDENTIAL_ROTATED" : "AGENT_CREDENTIAL_REGISTERED",
                "AGENT", agentId,
                Map.of("credentialId", created.id(), "keyId", created.keyId(),
                        "credentialType", created.credentialType()));
        return AgentCredentialResponse.from(created);
    }

    private static void validatePublicKey(String encodedPublicKey) {
        try {
            byte[] decoded = Base64.getDecoder().decode(encodedPublicKey);
            KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(decoded));
        } catch (Exception exception) {
            throw new ResponseStatusException(
                    HttpStatus.UNPROCESSABLE_ENTITY, "publicKeyX509Base64 must be a valid Ed25519 X.509 public key");
        }
    }
}
