package com.trustrail.api.security;

import java.util.UUID;

import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/security")
public class EmergencyLockdownController {

    private final TenantActorResolver actorResolver;
    private final EmergencyLockdownService lockdownService;

    public EmergencyLockdownController(
            TenantActorResolver actorResolver, EmergencyLockdownService lockdownService) {
        this.actorResolver = actorResolver;
        this.lockdownService = lockdownService;
    }

    @PostMapping("/freeze")
    public EmergencyFreezeResponse freeze(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @Valid @RequestBody EmergencyFreezeRequest request) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        return lockdownService.freeze(actor, request);
    }
}
