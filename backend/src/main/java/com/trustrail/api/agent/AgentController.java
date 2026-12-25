package com.trustrail.api.agent;

import java.net.URI;
import java.util.List;
import java.util.UUID;

import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantActorResolver;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1")
public class AgentController {

    private final TenantActorResolver actorResolver;
    private final AgentPassportService agentService;

    public AgentController(TenantActorResolver actorResolver, AgentPassportService agentService) {
        this.actorResolver = actorResolver;
        this.agentService = agentService;
    }

    @PostMapping("/agents")
    public ResponseEntity<AgentResponse> register(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @Valid @RequestBody AgentCreateRequest request) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        actor.requireAnyRole("ADMIN", "FINANCE");
        AgentResponse response = agentService.register(actor, request);
        return ResponseEntity.created(URI.create("/api/v1/agents/" + response.id())).body(response);
    }

    @GetMapping("/agents")
    public List<AgentResponse> list(@RequestHeader("X-Tenant-ID") UUID tenantId) {
        return agentService.list(actorResolver.requireActor(tenantId));
    }

    @PostMapping("/agents/{agentId}/suspend")
    public AgentResponse suspend(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable UUID agentId) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        actor.requireAnyRole("ADMIN", "FINANCE");
        return agentService.suspend(actor, agentId);
    }

    @PostMapping("/agents/{agentId}/revoke")
    public ResponseEntity<AgentResponse> revoke(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable UUID agentId) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        actor.requireAnyRole("ADMIN", "FINANCE");
        return ResponseEntity.status(HttpStatus.OK).body(agentService.revoke(actor, agentId));
    }
}
