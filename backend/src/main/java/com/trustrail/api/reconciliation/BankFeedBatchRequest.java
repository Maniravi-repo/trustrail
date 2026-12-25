package com.trustrail.api.reconciliation;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;

import jakarta.validation.Valid;
import jakarta.validation.constraints.DecimalMin;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record BankFeedBatchRequest(
        @NotBlank @Size(max = 40) String rail,
        @NotBlank @Pattern(regexp = "[A-Z]{3}") String currency,
        @NotBlank @Size(max = 150) String cursor,
        String expectedPreviousCursor,
        @NotNull BigDecimal openingBalance,
        @NotNull BigDecimal closingBalance,
        @NotNull List<@Valid BankFeedEntry> entries) {

    public record BankFeedEntry(
            @NotBlank @Size(max = 150) String bankTxRef,
            @Size(max = 150) String executionReference,
            @NotBlank @Pattern(regexp = "DEBIT|CREDIT") String direction,
            @NotNull @DecimalMin(value = "0.0001") BigDecimal amount,
            @NotBlank @Pattern(regexp = "[A-Z]{3}") String currency,
            @Size(max = 128) String beneficiaryFingerprint,
            @NotNull Instant occurredAt) { }
}
