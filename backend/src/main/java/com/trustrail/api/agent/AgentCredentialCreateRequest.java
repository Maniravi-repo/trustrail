package com.trustrail.api.agent;

import java.time.Instant;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record AgentCredentialCreateRequest(
        @NotBlank @Pattern(regexp = "PRIVATE_KEY_JWT|MTLS") String credentialType,
        @NotBlank @Size(max = 150) String keyId,
        @NotBlank @Size(max = 2048) String publicKeyX509Base64,
        Instant expiresAt) {
}
