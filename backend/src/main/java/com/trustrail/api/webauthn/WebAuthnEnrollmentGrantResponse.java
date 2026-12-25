package com.trustrail.api.webauthn;

import java.time.Instant;
import java.util.UUID;

public record WebAuthnEnrollmentGrantResponse(
        UUID grantId,
        UUID userId,
        String enrollmentToken,
        Instant expiresAt) {
}
