package com.trustrail.api.authorization;

import java.util.Map;
import java.util.UUID;

import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantActorResolver;
import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/executions")
public class ExecutionResolutionController {

    private final TenantActorResolver actorResolver;
    private final ExecutionResolutionService resolutionService;

    public ExecutionResolutionController(
            TenantActorResolver actorResolver, ExecutionResolutionService resolutionService) {
        this.actorResolver = actorResolver;
        this.resolutionService = resolutionService;
    }

    @PostMapping("/{decisionId}/resolve")
    public Map<String, Object> resolve(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable UUID decisionId,
            @Valid @RequestBody ExecutionResolutionRequest request) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        return resolutionService.resolve(actor, decisionId, request);
    }
}
