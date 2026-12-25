package com.trustrail.api.mandate;

import java.net.URI;
import java.util.List;
import java.util.UUID;

import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantActorResolver;
import com.trustrail.api.webauthn.WebAuthnChallengeResponse;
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
@RequestMapping("/api/v1")
public class MandateController {

    private final TenantActorResolver actorResolver;
    private final MandateService mandateService;

    public MandateController(TenantActorResolver actorResolver, MandateService mandateService) {
        this.actorResolver = actorResolver;
        this.mandateService = mandateService;
    }

    @PostMapping("/mandates")
    public ResponseEntity<MandateResponse> create(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @RequestHeader("Idempotency-Key") String idempotencyKey,
            @Valid @RequestBody MandateCreateRequest request) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        actor.requireAnyRole("ADMIN", "FINANCE");
        MandateResponse response = mandateService.create(actor, idempotencyKey, request);
        return ResponseEntity.created(URI.create("/api/v1/mandates/" + response.id())).body(response);
    }

    @PostMapping("/mandates/{mandateId}/submit")
    public MandateResponse submit(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable UUID mandateId) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        actor.requireAnyRole("ADMIN", "FINANCE");
        return mandateService.submit(actor, mandateId);
    }

    @GetMapping("/mandates")
    public List<MandateResponse> list(@RequestHeader("X-Tenant-ID") UUID tenantId) {
        return mandateService.list(actorResolver.requireActor(tenantId));
    }

    @GetMapping("/mandates/{mandateId}")
    public MandateResponse get(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable UUID mandateId) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        return mandateService.get(actor, mandateId);
    }

    @PostMapping("/mandates/{mandateId}/approval-challenges")
    public WebAuthnChallengeResponse createApprovalChallenge(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable UUID mandateId) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        actor.requireAnyRole("ADMIN", "FINANCE");
        return mandateService.startApproval(actor, mandateId);
    }

    @PostMapping("/mandates/{mandateId}/approve")
    public MandateResponse approve(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable UUID mandateId,
            @Valid @RequestBody HumanApproval approval) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        actor.requireAnyRole("ADMIN", "FINANCE");
        return mandateService.approve(actor, mandateId, approval);
    }

    @PostMapping("/mandates/{mandateId}/revoke")
    public MandateResponse revoke(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable UUID mandateId) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        actor.requireAnyRole("ADMIN", "FINANCE");
        return mandateService.revoke(actor, mandateId);
    }
}
