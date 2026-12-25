package com.trustrail.api.authorization;

import java.util.List;
import java.util.UUID;

import com.trustrail.api.mandate.HumanApproval;
import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantActorResolver;
import com.trustrail.api.webauthn.WebAuthnChallengeResponse;
import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/approvals")
public class ApprovalController {

    private final TenantActorResolver actorResolver;
    private final ApprovalService approvalService;

    public ApprovalController(TenantActorResolver actorResolver, ApprovalService approvalService) {
        this.actorResolver = actorResolver;
        this.approvalService = approvalService;
    }

    @GetMapping("/pending")
    public List<ApprovalSummary> listPending(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @RequestParam(defaultValue = "50") int limit) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        return approvalService.listPending(actor, limit);
    }

    @GetMapping("/{approvalId}")
    public ApprovalSummary get(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable UUID approvalId) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        return approvalService.get(actor, approvalId);
    }

    @PostMapping("/{approvalId}/challenges")
    public WebAuthnChallengeResponse createChallenge(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable UUID approvalId,
            @Valid @RequestBody ApprovalChallengeRequest request) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        return approvalService.startChallenge(actor, approvalId, request.decision());
    }

    @PostMapping("/{approvalId}/approve")
    public AuthorizationDecisionResponse approve(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable UUID approvalId,
            @Valid @RequestBody HumanApproval approval) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        return approvalService.approve(actor, approvalId, approval);
    }

    @PostMapping("/{approvalId}/reject")
    public AuthorizationDecisionResponse reject(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable UUID approvalId,
            @Valid @RequestBody HumanApproval approval) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        return approvalService.reject(actor, approvalId, approval);
    }
}
