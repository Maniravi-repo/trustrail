package com.trustrail.api.authorization;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import jakarta.validation.constraints.Pattern;

public record ConsumeRequest(
        @NotBlank @Size(max = 8192) String authorizationToken,
        @NotBlank @Size(max = 128) @Pattern(regexp = "sha256:[0-9a-f]{64}") String transactionHash,
        @NotBlank @Size(max = 150) String integrationId) {
}
