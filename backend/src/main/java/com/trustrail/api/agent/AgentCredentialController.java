package com.trustrail.api.agent;

import java.net.URI;
import java.util.List;
import java.util.UUID;

import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantActorResolver;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/agents/{agentId}/credentials")
public class AgentCredentialController {

    private final TenantActorResolver actorResolver;
    private final AgentCredentialService credentialService;

    public AgentCredentialController(
            TenantActorResolver actorResolver, AgentCredentialService credentialService) {
        this.actorResolver = actorResolver;
        this.credentialService = credentialService;
    }

    @GetMapping
    public List<AgentCredentialResponse> list(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable UUID agentId) {
        return credentialService.list(actorResolver.requireActor(tenantId), agentId);
    }

    @PostMapping
    public ResponseEntity<AgentCredentialResponse> register(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable UUID agentId,
            @Valid @RequestBody AgentCredentialCreateRequest request) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        AgentCredentialResponse response = credentialService.register(actor, agentId, request);
        return ResponseEntity.created(URI.create("/api/v1/agents/" + agentId + "/credentials/" + response.id()))
                .body(response);
    }

    @PostMapping("/rotate")
    public AgentCredentialResponse rotate(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable UUID agentId,
            @Valid @RequestBody AgentCredentialCreateRequest request) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        return credentialService.rotate(actor, agentId, request);
    }
}
