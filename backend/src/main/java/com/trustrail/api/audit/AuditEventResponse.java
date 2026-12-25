package com.trustrail.api.audit;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

public record AuditEventResponse(
        UUID id,
        long chainSeq,
        String actorType,
        UUID actorId,
        String eventType,
        String resourceType,
        UUID resourceId,
        Map<String, Object> eventPayload,
        String previousEventHash,
        String eventHash,
        Instant occurredAt) { }
