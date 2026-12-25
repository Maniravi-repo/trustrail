package com.trustrail.api.security;

import java.time.Instant;
import java.util.UUID;

public record EmergencyFreezeResponse(
        String targetType,
        String targetReference,
        long newTenantRevocationEpoch,
        int affectedRecords,
        String reason,
        Instant frozenAt) {
}
