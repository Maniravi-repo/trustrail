package com.trustrail.api.agent;

import java.util.UUID;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record AgentCreateRequest(
        @NotBlank
        @Size(max = 100)
        @Pattern(regexp = "^[A-Za-z0-9][A-Za-z0-9._:-]*$")
        String agentKey,
        @NotBlank @Size(max = 200) String name,
        @NotNull UUID ownerUserId,
        @Size(max = 80) String framework,
        @NotNull AgentEnvironment environment) {
}
