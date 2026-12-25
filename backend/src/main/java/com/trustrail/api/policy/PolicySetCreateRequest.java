package com.trustrail.api.policy;

import java.util.Map;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record PolicySetCreateRequest(
        @NotBlank
        @Size(max = 150)
        @Pattern(regexp = "^[A-Za-z0-9][A-Za-z0-9._:-]*$")
        String name,
        @NotNull Map<String, Object> rules) {
}
