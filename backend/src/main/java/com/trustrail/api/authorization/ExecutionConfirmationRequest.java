package com.trustrail.api.authorization;

import java.util.UUID;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record ExecutionConfirmationRequest(
        @NotNull UUID decisionId,
        @NotBlank @Size(max = 150) String executionReference,
        @NotBlank @Pattern(regexp = "SUCCEEDED|FAILED|UNKNOWN") String executionStatus,
        JsonNode evidence) {
}
