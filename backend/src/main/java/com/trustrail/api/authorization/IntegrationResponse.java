package com.trustrail.api.authorization;

import java.time.Instant;
import java.util.UUID;

public record IntegrationResponse(UUID id, String clientId, String name, String status, Instant createdAt) {
}
