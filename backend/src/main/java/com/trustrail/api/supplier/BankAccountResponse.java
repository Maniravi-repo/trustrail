package com.trustrail.api.supplier;

import java.time.Instant;
import java.util.UUID;

public record BankAccountResponse(
        UUID id,
        UUID supplierId,
        int accountVersion,
        String fingerprintKeyId,
        String maskedAccount,
        String bankCountry,
        String currency,
        String verificationStatus,
        UUID createdBy,
        UUID verifiedBy,
        Instant verifiedAt,
        Instant activatesAt,
        String status,
        Instant createdAt,
        String syncStatus,
        boolean paymentReady) {

    public static BankAccountResponse from(BankAccountRecord account) {
        return from(account, "UNKNOWN", false);
    }

    public static BankAccountResponse from(BankAccountRecord account, String syncStatus, boolean paymentReady) {
        return new BankAccountResponse(
                account.id(), account.supplierId(), account.accountVersion(), account.fingerprintKeyId(),
                account.maskedAccount(), account.bankCountry(), account.currency(),
                account.verificationStatus(), account.createdBy(), account.verifiedBy(),
                account.verifiedAt(), account.activatesAt(), account.status(), account.createdAt(),
                syncStatus, paymentReady);
    }
}
