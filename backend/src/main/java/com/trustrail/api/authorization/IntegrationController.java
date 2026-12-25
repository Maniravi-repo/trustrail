package com.trustrail.api.authorization;

import java.util.List;
import java.util.UUID;

import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantActorResolver;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/integrations")
public class IntegrationController {

    private final TenantActorResolver actorResolver;
    private final IntegrationService integrationService;

    public IntegrationController(TenantActorResolver actorResolver, IntegrationService integrationService) {
        this.actorResolver = actorResolver;
        this.integrationService = integrationService;
    }

    @GetMapping
    public List<IntegrationResponse> list(@RequestHeader("X-Tenant-ID") UUID tenantId) {
        return integrationService.list(actorResolver.requireActor(tenantId));
    }

    @PostMapping
    public ResponseEntity<IntegrationResponse> register(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @Valid @RequestBody IntegrationCreateRequest request) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        actor.requireAnyRole("ADMIN", "FINANCE");
        IntegrationResponse response = integrationService.register(actor, request);
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }
}
