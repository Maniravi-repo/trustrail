package com.trustrail.api.webauthn;

import java.util.UUID;

public record WebAuthnChallengeRecord(
        UUID id,
        String purpose,
        UUID resourceId,
        String requestJson,
        String payloadHash) {
}
