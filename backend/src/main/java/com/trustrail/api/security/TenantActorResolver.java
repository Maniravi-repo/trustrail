package com.trustrail.api.security;

import java.util.List;
import java.util.UUID;

import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Component
public class TenantActorResolver {

    private final JdbcTemplate jdbcTemplate;
    private final TenantContext tenantContext;

    public TenantActorResolver(JdbcTemplate jdbcTemplate, TenantContext tenantContext) {
        this.jdbcTemplate = jdbcTemplate;
        this.tenantContext = tenantContext;
    }

    @Transactional(readOnly = true)
    public TenantActor requireActor(UUID tenantHeader) {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (!(authentication instanceof JwtAuthenticationToken jwtAuthentication)) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "A validated bearer token is required");
        }

        String tenantClaim = jwtAuthentication.getToken().getClaimAsString("tenant_id");
        String subject = jwtAuthentication.getToken().getSubject();
        UUID tokenTenant;
        try {
            tokenTenant = UUID.fromString(tenantClaim);
        } catch (RuntimeException exception) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Token has no valid tenant_id claim");
        }
        if (subject == null || subject.isBlank()) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Token has no subject claim");
        }
        if (!tokenTenant.equals(tenantHeader)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Tenant header does not match token tenant");
        }

        tenantContext.setTenant(tokenTenant);
        List<TenantActor> actors = jdbcTemplate.query("""
                SELECT u.tenant_id, u.id, u.external_subject, u.role
                FROM users u
                JOIN tenants t ON t.id = u.tenant_id
                WHERE u.tenant_id = ?
                  AND u.external_subject = ?
                  AND u.status = 'ACTIVE'
                  AND t.status = 'ACTIVE'
                """, (resultSet, rowNumber) -> new TenantActor(
                resultSet.getObject("tenant_id", UUID.class),
                resultSet.getObject("id", UUID.class),
                resultSet.getString("external_subject"),
                resultSet.getString("role")), tokenTenant, subject);

        if (actors.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Active tenant user was not found");
        }
        return actors.getFirst();
    }
}
