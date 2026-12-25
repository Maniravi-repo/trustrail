package com.trustrail.api.webauthn;

import java.util.UUID;

import jakarta.validation.constraints.NotNull;

public record WebAuthnEnrollmentGrantRequest(@NotNull UUID userId) {
}
