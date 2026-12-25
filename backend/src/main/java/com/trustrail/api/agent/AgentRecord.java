package com.trustrail.api.agent;

import java.time.Instant;
import java.util.UUID;

public record AgentRecord(
        UUID id,
        UUID tenantId,
        String agentKey,
        String name,
        UUID ownerUserId,
        String framework,
        AgentEnvironment environment,
        AgentStatus status,
        Instant createdAt,
        Instant revokedAt) {
}
