package com.trustrail.api.security;

import java.util.UUID;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record EmergencyFreezeRequest(
        @NotBlank @Pattern(regexp = "TENANT|AGENT|MANDATE|SUPPLIER|INTEGRATION") String targetType,
        UUID targetId,
        String integrationClientId,
        @NotBlank @Size(max = 500) String reason) {
}
