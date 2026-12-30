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

    public record RailResetCreateRequest(
            @jakarta.validation.constraints.NotBlank @jakarta.validation.constraints.Size(max = 500) String reason,
            @jakarta.validation.constraints.NotBlank @jakarta.validation.constraints.Size(max = 250) String evidenceRef) { }

    public record RailResetDecisionRequest(
            @jakarta.validation.constraints.Size(max = 500) String decisionNote) { }

    @PostMapping("/feeds/{rail}/reset-requests")
    public Map<String, Object> requestRailReset(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @org.springframework.web.bind.annotation.PathVariable String rail,
            @Valid @RequestBody RailResetCreateRequest request) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        return reconciliationService.requestRailReset(actor, rail, request.reason(), request.evidenceRef());
    }

    @PostMapping("/feeds/{rail}/reset-requests/{requestId}/approve")
    public Map<String, Object> approveRailReset(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @org.springframework.web.bind.annotation.PathVariable String rail,
            @org.springframework.web.bind.annotation.PathVariable UUID requestId,
            @Valid @RequestBody(required = false) RailResetDecisionRequest request) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        return reconciliationService.approveRailReset(
                actor, rail, requestId, request == null ? "" : request.decisionNote());
    }

    @PostMapping("/feeds/{rail}/reset-requests/{requestId}/reject")
    public Map<String, Object> rejectRailReset(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @org.springframework.web.bind.annotation.PathVariable String rail,
            @org.springframework.web.bind.annotation.PathVariable UUID requestId,
            @Valid @RequestBody(required = false) RailResetDecisionRequest request) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        return reconciliationService.rejectRailReset(
                actor, rail, requestId, request == null ? "" : request.decisionNote());
    }

    @GetMapping("/status")
    public Map<String, Object> status(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @RequestParam(defaultValue = "50") int limit) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        return reconciliationService.status(actor, limit);
    }
}
