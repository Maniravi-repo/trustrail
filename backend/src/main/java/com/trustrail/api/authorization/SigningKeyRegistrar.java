package com.trustrail.api.authorization;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

@Component
public class SigningKeyRegistrar implements ApplicationRunner {

    private final SigningKeyRepository repository;
    private final TenantDecisionSignerResolver signerResolver;

    public SigningKeyRegistrar(SigningKeyRepository repository, DecisionSigner signingService) {
        this(repository, TenantDecisionSignerResolver.single(signingService));
    }

    @Autowired
    public SigningKeyRegistrar(SigningKeyRepository repository, TenantDecisionSignerResolver signerResolver) {
        this.repository = repository;
        this.signerResolver = signerResolver;
    }

    @Override
    public void run(ApplicationArguments args) {
        for (DecisionSigner signer : signerResolver.allSigners()) {
            repository.registerCurrent(signer);
        }
    }
}
