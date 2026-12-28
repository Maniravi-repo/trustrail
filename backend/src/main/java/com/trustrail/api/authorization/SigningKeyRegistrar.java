package com.trustrail.api.authorization;

import java.util.List;
import java.util.UUID;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.lang.Nullable;
import org.springframework.stereotype.Component;

@Component
public class SigningKeyRegistrar implements ApplicationRunner {

    private final SigningKeyRepository repository;
    private final TenantDecisionSignerResolver signerResolver;
    private final JdbcTemplate jdbcTemplate;

    public SigningKeyRegistrar(SigningKeyRepository repository, DecisionSigner signingService) {
        this(repository, TenantDecisionSignerResolver.single(signingService), null);
    }

    public SigningKeyRegistrar(SigningKeyRepository repository, TenantDecisionSignerResolver signerResolver) {
        this(repository, signerResolver, null);
    }

    @Autowired
    public SigningKeyRegistrar(
            SigningKeyRepository repository,
            TenantDecisionSignerResolver signerResolver,
            @Nullable JdbcTemplate jdbcTemplate) {
        this.repository = repository;
        this.signerResolver = signerResolver;
        this.jdbcTemplate = jdbcTemplate;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (signerResolver.isRequireTenantIsolatedKeys() && jdbcTemplate != null) {
            List<UUID> activeTenants = jdbcTemplate.queryForList(
                    "SELECT id FROM tenants WHERE status = 'ACTIVE'", UUID.class);
            signerResolver.verifyTenantsCovered(activeTenants);
        }
        for (DecisionSigner signer : signerResolver.allSigners()) {
            repository.registerCurrent(signer);
        }
    }
}
