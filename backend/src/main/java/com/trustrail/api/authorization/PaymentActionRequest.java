package com.trustrail.api.authorization;

import java.math.BigDecimal;
import java.util.UUID;

import jakarta.validation.constraints.DecimalMin;
import jakarta.validation.constraints.Digits;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record PaymentActionRequest(
        @NotBlank @Pattern(regexp = "INVOICE_PAYMENT") String type,
        @NotNull UUID supplierId,
        @NotNull UUID bankAccountId,
        @NotBlank @Size(max = 150) String invoiceReference,
        @NotNull @DecimalMin(value = "0.0001") @Digits(integer = 15, fraction = 4) BigDecimal amount,
        @NotBlank @Pattern(regexp = "[A-Z]{3}") String currency,
        @Size(max = 150) String businessReference,
        @Size(max = 40) String rail,
        @Size(max = 20) String valueDate,
        @Size(max = 10) String feeBearer) {

    public PaymentActionRequest(
            String type,
            UUID supplierId,
            UUID bankAccountId,
            String invoiceReference,
            BigDecimal amount,
            String currency,
            String businessReference) {
        this(type, supplierId, bankAccountId, invoiceReference, amount, currency,
                businessReference, "BANK_TRANSFER", null, "SHA");
    }

    public String effectiveRail() {
        return rail == null || rail.isBlank() ? "BANK_TRANSFER" : rail.trim().toUpperCase(java.util.Locale.ROOT);
    }

    public String effectiveFeeBearer() {
        return feeBearer == null || feeBearer.isBlank() ? "SHA" : feeBearer.trim().toUpperCase(java.util.Locale.ROOT);
    }
}
