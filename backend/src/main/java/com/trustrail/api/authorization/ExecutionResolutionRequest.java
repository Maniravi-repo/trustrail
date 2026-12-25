package com.trustrail.api.authorization;

import java.util.UUID;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record ExecutionResolutionRequest(
        @NotBlank @Pattern(regexp = "CONFIRMED_SUCCEEDED|CONFIRMED_FAILED") String resolution,
        @NotBlank @Size(max = 250) String bankEvidenceRef,
        @NotNull UUID secondApproverId) {
}
