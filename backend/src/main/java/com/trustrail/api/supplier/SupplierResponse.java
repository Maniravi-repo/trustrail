package com.trustrail.api.supplier;

import java.time.Instant;
import java.util.UUID;

public record SupplierResponse(
        UUID id,
        String supplierKey,
        String name,
        String countryCode,
        String status,
        Instant createdAt) {

    public static SupplierResponse from(SupplierRecord supplier) {
        return new SupplierResponse(
                supplier.id(), supplier.supplierKey(), supplier.name(), supplier.countryCode(),
                supplier.status(), supplier.createdAt());
    }
}
