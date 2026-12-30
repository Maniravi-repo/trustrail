package com.trustrail.api.authorization;

import java.util.Map;
import java.util.UUID;

import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantActorResolver;
import com.trustrail.api.webauthn.WebAuthnChallengeResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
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

    public record ResolutionChallengeRequest(
            @NotBlank @Pattern(regexp = "CONFIRMED_SUCCEEDED|CONFIRMED_FAILED") String resolution,
            @NotBlank @Size(max = 250) String bankEvidenceRef) { }

    @PostMapping("/{decisionId}/resolve/challenges")
    public WebAuthnChallengeResponse startChallenge(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable UUID decisionId,
            @Valid @RequestBody ResolutionChallengeRequest request) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        return resolutionService.startChallenge(actor, decisionId, request.resolution(), request.bankEvidenceRef());
    }

    public record ResolutionRejectRequest(
            @NotBlank @Size(max = 500) String reason) { }

    @PostMapping("/{decisionId}/resolve")
    public Map<String, Object> resolve(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable UUID decisionId,
            @Valid @RequestBody ExecutionResolutionRequest request) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        return resolutionService.resolve(actor, decisionId, request);
    }

    @PostMapping("/{decisionId}/resolve/reject")
    public Map<String, Object> reject(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable UUID decisionId,
            @Valid @RequestBody ResolutionRejectRequest request) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        return resolutionService.reject(actor, decisionId, request.reason());
    }
}
