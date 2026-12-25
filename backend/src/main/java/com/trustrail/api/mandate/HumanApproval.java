package com.trustrail.api.mandate;

import java.util.UUID;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.validation.constraints.NotNull;

public record HumanApproval(
        @NotNull UUID challengeId,
        @NotNull JsonNode assertion) {
}
