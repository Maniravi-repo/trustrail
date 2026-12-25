package com.trustrail.api.supplier;

import java.time.Instant;
import java.util.UUID;

public record BankAccountRecord(
        UUID id,
        UUID tenantId,
        UUID supplierId,
        String accountFingerprint,
        String fingerprintKeyId,
        String fingerprintAlgorithm,
        int accountVersion,
        String maskedAccount,
        String bankCountry,
        String currency,
        String verificationStatus,
        UUID createdBy,
        UUID verifiedBy,
        Instant verifiedAt,
        Instant activatesAt,
        String status,
        Instant createdAt) {
}
