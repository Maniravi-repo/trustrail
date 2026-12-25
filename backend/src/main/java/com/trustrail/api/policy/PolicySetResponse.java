package com.trustrail.api.policy;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

public record PolicySetResponse(
        UUID id,
        String name,
        int version,
        String status,
        Map<String, Object> rules,
        UUID createdBy,
        Instant createdAt) {

    public static PolicySetResponse from(PolicySetRecord record) {
        return new PolicySetResponse(
                record.id(), record.name(), record.version(), record.status(),
                record.rules(), record.createdBy(), record.createdAt());
    }
}
