package com.trustrail.api.supplier;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record SupplierCreateRequest(
        @NotBlank
        @Size(max = 100)
        @Pattern(regexp = "^[A-Za-z0-9][A-Za-z0-9._:-]*$")
        String supplierKey,
        @NotBlank @Size(max = 200) String name,
        @NotBlank @Pattern(regexp = "^[A-Z]{2}$") String countryCode) {
}
