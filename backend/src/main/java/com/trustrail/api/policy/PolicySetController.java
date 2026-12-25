package com.trustrail.api.policy;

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
@RequestMapping("/api/v1/policies")
public class PolicySetController {

    private final TenantActorResolver actorResolver;
    private final PolicySetService policySetService;

    public PolicySetController(TenantActorResolver actorResolver, PolicySetService policySetService) {
        this.actorResolver = actorResolver;
        this.policySetService = policySetService;
    }

    @GetMapping
    public List<PolicySetResponse> list(@RequestHeader("X-Tenant-ID") UUID tenantId) {
        return policySetService.list(actorResolver.requireActor(tenantId));
    }

    @PostMapping
    public ResponseEntity<PolicySetResponse> create(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @Valid @RequestBody PolicySetCreateRequest request) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        PolicySetResponse response = policySetService.create(actor, request);
        return ResponseEntity.created(URI.create("/api/v1/policies/" + response.id())).body(response);
    }

    @PostMapping("/{policyId}/activate")
    public PolicySetResponse activate(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable UUID policyId) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        return policySetService.activate(actor, policyId);
    }
}
