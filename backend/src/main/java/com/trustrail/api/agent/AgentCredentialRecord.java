package com.trustrail.api.agent;

import java.time.Instant;
import java.util.UUID;

public record AgentCredentialRecord(
        UUID id,
        UUID tenantId,
        UUID agentId,
        String credentialType,
        String keyId,
        String publicKeyReference,
        String status,
        Instant expiresAt,
        Instant createdAt) {
}
