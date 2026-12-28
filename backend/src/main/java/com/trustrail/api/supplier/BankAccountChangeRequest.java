package com.trustrail.api.supplier;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record BankAccountChangeRequest(
        @NotBlank @Size(max = 128) String accountFingerprint,
        @Size(max = 40) String maskedAccount,
        @NotBlank @Pattern(regexp = "^[A-Z]{2}$") String bankCountry,
        @NotBlank @Pattern(regexp = "^[A-Z]{3}$") String currency,
        @Size(max = 500) String evidenceReference) {
}
