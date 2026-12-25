package com.trustrail.api.security;

import java.util.UUID;

import com.trustrail.api.authorization.IntegrationClientRepository;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Component
public class IntegrationActorResolver {

    private final TenantContext tenantContext;
    private final IntegrationClientRepository integrationRepository;

    public IntegrationActorResolver(TenantContext tenantContext, IntegrationClientRepository integrationRepository) {
        this.tenantContext = tenantContext;
        this.integrationRepository = integrationRepository;
    }

    @Transactional(readOnly = true)
    public IntegrationActor requireIntegration(UUID tenantHeader) {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (!(authentication instanceof JwtAuthenticationToken jwtAuthentication)) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "A validated integration bearer token is required");
        }
        String tenantClaim = jwtAuthentication.getToken().getClaimAsString("tenant_id");
        String clientId = jwtAuthentication.getToken().getClaimAsString("azp");
        String integrationClaim = jwtAuthentication.getToken().getClaimAsString("integration_id");
        String subject = jwtAuthentication.getToken().getSubject();
        UUID tenantId;
        try {
            tenantId = UUID.fromString(tenantClaim);
        } catch (RuntimeException exception) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Integration token has no valid tenant_id claim");
        }
        if (!tenantId.equals(tenantHeader)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Tenant header does not match integration token tenant");
        }
        if (clientId == null || clientId.isBlank()) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Integration token has no azp client identifier");
        }
        if (!clientId.equals(integrationClaim)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                    "Integration token was not issued with the trusted integration_id claim");
        }
        if (subject == null || subject.isBlank()) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Integration token has no subject claim");
        }
        tenantContext.setTenant(tenantId);
        IntegrationClientRepository.IntegrationActorRecord integration = integrationRepository.findActive(tenantId, clientId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.FORBIDDEN,
                        "Active integration client is not registered for this tenant"));
        return new IntegrationActor(tenantId, integration.id(), integration.clientId());
    }
}
