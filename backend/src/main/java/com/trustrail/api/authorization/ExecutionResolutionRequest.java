package com.trustrail.api.authorization;

import java.util.UUID;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * Signed passkey resolution step for an UNKNOWN execution.
 * Closes F-04: callers can no longer supply a colleague's secondApproverId; two
 * distinct authenticated users must each complete a WebAuthn passkey assertion.
 */
public record ExecutionResolutionRequest(
        @NotBlank @Pattern(regexp = "CONFIRMED_SUCCEEDED|CONFIRMED_FAILED") String resolution,
        @NotBlank @Size(max = 250) String bankEvidenceRef,
        @NotNull UUID challengeId,
        @NotNull JsonNode assertion) {
}
