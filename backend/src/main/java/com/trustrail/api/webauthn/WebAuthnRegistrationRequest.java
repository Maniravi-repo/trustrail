package com.trustrail.api.webauthn;

import java.util.UUID;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.validation.constraints.NotNull;

public record WebAuthnRegistrationRequest(
        @NotNull UUID challengeId,
        @NotNull JsonNode credential,
        String enrollmentGrantToken) {

    public WebAuthnRegistrationRequest(UUID challengeId, JsonNode credential) {
        this(challengeId, credential, null);
    }
}
