package com.trustrail.api.supplier;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record BankAccountRevokeRequest(
        @NotBlank @Size(max = 500) String reason) {
}
