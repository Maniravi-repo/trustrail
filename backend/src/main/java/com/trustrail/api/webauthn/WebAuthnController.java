package com.trustrail.api.webauthn;

import java.util.UUID;

import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantActorResolver;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/auth/webauthn")
public class WebAuthnController {

    private final TenantActorResolver actorResolver;
    private final WebAuthnService webAuthnService;

    public WebAuthnController(TenantActorResolver actorResolver, WebAuthnService webAuthnService) {
        this.actorResolver = actorResolver;
        this.webAuthnService = webAuthnService;
    }

    @PostMapping("/enrollment-grants")
    public ResponseEntity<WebAuthnEnrollmentGrantResponse> issueEnrollmentGrant(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @Valid @RequestBody WebAuthnEnrollmentGrantRequest request) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        actor.requireAnyRole("ADMIN");
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(webAuthnService.issueEnrollmentGrant(actor, request.userId()));
    }

    @PostMapping("/registration-challenges")
    public WebAuthnChallengeResponse startCredentialRegistration(
            @RequestHeader("X-Tenant-ID") UUID tenantId) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        return webAuthnService.startRegistration(actor);
    }

    @PostMapping("/credentials")
    public ResponseEntity<Void> finishCredentialRegistration(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @Valid @RequestBody WebAuthnRegistrationRequest registration) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        webAuthnService.finishRegistration(actor, registration);
        return ResponseEntity.status(HttpStatus.CREATED).build();
    }
}
