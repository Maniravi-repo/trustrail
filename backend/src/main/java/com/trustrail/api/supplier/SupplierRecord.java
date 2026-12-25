package com.trustrail.api.supplier;

import java.time.Instant;
import java.util.UUID;

public record SupplierRecord(
        UUID id,
        UUID tenantId,
        String supplierKey,
        String name,
        String countryCode,
        String status,
        Instant createdAt) {
}
