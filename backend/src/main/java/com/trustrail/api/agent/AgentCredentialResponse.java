package com.trustrail.api.agent;

import java.time.Instant;
import java.util.UUID;

public record AgentCredentialResponse(
        UUID id,
        UUID agentId,
        String credentialType,
        String keyId,
        String status,
        Instant expiresAt,
        Instant createdAt) {

    public static AgentCredentialResponse from(AgentCredentialRecord record) {
        return new AgentCredentialResponse(
                record.id(), record.agentId(), record.credentialType(),
                record.keyId(), record.status(), record.expiresAt(), record.createdAt());
    }
}
