package com.trustrail.api.authorization;

import java.util.List;
import java.util.UUID;

import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantContext;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class IntegrationService {

    private final IntegrationClientRepository repository;
    private final TenantContext tenantContext;

    public IntegrationService(IntegrationClientRepository repository, TenantContext tenantContext) {
        this.repository = repository;
        this.tenantContext = tenantContext;
    }

    @Transactional(readOnly = true)
    public List<IntegrationResponse> list(TenantActor actor) {
        tenantContext.setTenant(actor.tenantId());
        return repository.list(actor.tenantId());
    }

    @Transactional
    public IntegrationResponse register(TenantActor actor, IntegrationCreateRequest request) {
        tenantContext.setTenant(actor.tenantId());
        try {
            return repository.register(actor.tenantId(), actor.userId(), request);
        } catch (DuplicateKeyException exception) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "An integration with this clientId is already registered in the tenant");
        }
    }
}
