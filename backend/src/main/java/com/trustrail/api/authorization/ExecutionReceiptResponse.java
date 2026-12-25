package com.trustrail.api.authorization;

import java.time.Instant;
import java.util.UUID;

import com.fasterxml.jackson.databind.JsonNode;

public record ExecutionReceiptResponse(
        UUID executionReceiptId,
        UUID decisionId,
        String executionReference,
        String executionStatus,
        JsonNode evidence,
        Instant receivedAt) {
}
