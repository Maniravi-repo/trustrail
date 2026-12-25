package com.trustrail.api.mandate;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import jakarta.validation.constraints.DecimalMin;
import jakarta.validation.constraints.Digits;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record MandateCreateRequest(
        @NotNull UUID agentId,
        @NotNull MandateActionType actionType,
        @NotNull @Pattern(regexp = "^[A-Z]{3}$") String currency,
        @NotNull @DecimalMin(value = "0.0001") @Digits(integer = 15, fraction = 4) BigDecimal maxAmount,
        @NotNull @DecimalMin(value = "0.0001") @Digits(integer = 15, fraction = 4) BigDecimal maxPerTransaction,
        @NotEmpty @Size(max = 100) List<@NotNull UUID> allowedSupplierIds,
        @DecimalMin(value = "0.0000") @Digits(integer = 15, fraction = 4) BigDecimal humanApprovalAbove,
        @NotNull Instant validFrom,
        @NotNull Instant expiresAt) {
}
