package com.trustrail.api.authorization;

import java.util.UUID;

import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantActorResolver;
import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/authorization")
public class AuthorizationDecisionController {

    private final TenantActorResolver actorResolver;
    private final AuthorizationDecisionService decisionService;

    public AuthorizationDecisionController(
            TenantActorResolver actorResolver,
            AuthorizationDecisionService decisionService) {
        this.actorResolver = actorResolver;
        this.decisionService = decisionService;
    }

    @PostMapping("/decisions")
    public AuthorizationDecisionResponse evaluate(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @RequestHeader("Idempotency-Key") String idempotencyKey,
            @RequestHeader(value = "X-Agent-Assertion", required = false) String agentAssertion,
            @Valid @RequestBody AuthorizationEvaluationRequest request) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        return decisionService.evaluate(actor, idempotencyKey, request, agentAssertion);
    }
}
