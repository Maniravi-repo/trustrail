package com.trustrail.api.authorization;

import java.util.Map;
import java.util.UUID;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record AuthorizationEvaluationRequest(
        @NotNull UUID agentId,
        @NotNull UUID mandateId,
        @NotBlank @Size(max = 150) String integrationId,
        @NotNull @Valid PaymentActionRequest action,
        Map<String, String> context) {
}
