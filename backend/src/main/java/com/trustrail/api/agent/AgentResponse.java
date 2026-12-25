package com.trustrail.api.agent;

import java.time.Instant;
import java.util.UUID;

public record AgentResponse(
        UUID id,
        String agentKey,
        String name,
        UUID ownerUserId,
        String framework,
        AgentEnvironment environment,
        AgentStatus status,
        Instant createdAt,
        Instant revokedAt) {

    public static AgentResponse from(AgentRecord agent) {
        return new AgentResponse(
                agent.id(), agent.agentKey(), agent.name(), agent.ownerUserId(), agent.framework(),
                agent.environment(), agent.status(), agent.createdAt(), agent.revokedAt());
    }
}
