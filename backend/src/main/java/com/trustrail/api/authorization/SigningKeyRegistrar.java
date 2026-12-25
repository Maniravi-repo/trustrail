package com.trustrail.api.authorization;

import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

@Component
public class SigningKeyRegistrar implements ApplicationRunner {

    private final SigningKeyRepository repository;
    private final DecisionSigner signingService;

    public SigningKeyRegistrar(SigningKeyRepository repository, DecisionSigner signingService) {
        this.repository = repository;
        this.signingService = signingService;
    }

    @Override
    public void run(ApplicationArguments args) {
        repository.registerCurrent(signingService);
    }
}
