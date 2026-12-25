package com.trustrail.api.security;

import java.util.Arrays;
import java.util.UUID;

import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

public record TenantActor(UUID tenantId, UUID userId, String externalSubject, String role) {

    public void requireAnyRole(String... permittedRoles) {
        if (Arrays.stream(permittedRoles).noneMatch(role::equals)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Caller role is not permitted for this action");
        }
    }
}
