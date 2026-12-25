package com.trustrail.api.authorization;

import java.util.UUID;

import com.trustrail.api.security.IntegrationActorResolver;
import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantActorResolver;
import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/v1/receipts")
public class ReceiptController {

    private final TenantActorResolver actorResolver;
    private final IntegrationActorResolver integrationActorResolver;
    private final ReceiptService receiptService;

    public ReceiptController(
            TenantActorResolver actorResolver,
            IntegrationActorResolver integrationActorResolver,
            ReceiptService receiptService) {
        this.actorResolver = actorResolver;
        this.integrationActorResolver = integrationActorResolver;
        this.receiptService = receiptService;
    }

    @GetMapping("/{receiptId}")
    public DecisionReceipt get(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable UUID receiptId) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        return receiptService.get(actor, receiptId);
    }

    @PostMapping("/verify")
    public ReceiptVerificationResponse verify(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @Valid @RequestBody ReceiptVerifyRequest request) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        return receiptService.verify(actor, request.receiptId());
    }

    @GetMapping("/keys/{keyId}")
    public ReceiptSigningKeyResponse signingKey(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable String keyId) {
        try {
            TenantActor actor = actorResolver.requireActor(tenantId);
            actor.requireAnyRole("ADMIN", "FINANCE", "AUDITOR");
        } catch (ResponseStatusException ignored) {
            integrationActorResolver.requireIntegration(tenantId);
        }
        return receiptService.key(keyId);
    }
}
