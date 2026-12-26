package com.trustrail.api.authorization;

import java.time.Instant;
import java.util.UUID;

public record ConsumeResponse(UUID decisionId, String transactionHash, Instant consumedAt, boolean replayed) {
}
