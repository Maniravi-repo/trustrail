package com.trustrail.api.supplier;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record BankAccountCreateRequest(
        @Size(min = 32, max = 128) String accountFingerprint,
        @Size(max = 40) String maskedAccount,
        @NotBlank @Pattern(regexp = "^[A-Z]{2}$") String bankCountry,
        @NotBlank @Pattern(regexp = "^[A-Z]{3}$") String currency,
        @NotBlank @Size(max = 500) String evidenceReference,
        @Size(max = 64) String routingCode,
        @Size(max = 64) String accountNumber) {

    public BankAccountCreateRequest(
            String accountFingerprint, String maskedAccount, String bankCountry,
            String currency, String evidenceReference) {
        this(accountFingerprint, maskedAccount, bankCountry, currency, evidenceReference, null, null);
    }
}
