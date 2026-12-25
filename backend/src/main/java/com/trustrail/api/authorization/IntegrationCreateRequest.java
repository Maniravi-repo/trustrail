package com.trustrail.api.authorization;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record IntegrationCreateRequest(
        @NotBlank @Size(max = 150) String clientId,
        @NotBlank @Size(max = 150) String name) {
}
