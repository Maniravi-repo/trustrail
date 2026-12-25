package com.trustrail.api.reconciliation;

import java.util.Map;
import java.util.UUID;

import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantActorResolver;
import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/reconciliation")
public class ReconciliationController {

    private final TenantActorResolver actorResolver;
    private final ReconciliationService reconciliationService;

    public ReconciliationController(
            TenantActorResolver actorResolver, ReconciliationService reconciliationService) {
        this.actorResolver = actorResolver;
        this.reconciliationService = reconciliationService;
    }

    @PostMapping("/bank-feed")
    public ReconciliationBatchResponse ingestBankFeed(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @Valid @RequestBody BankFeedBatchRequest request) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        return reconciliationService.ingestBankFeed(actor, request);
    }

    @GetMapping("/status")
    public Map<String, Object> status(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @RequestParam(defaultValue = "50") int limit) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        return reconciliationService.status(actor, limit);
    }
}
