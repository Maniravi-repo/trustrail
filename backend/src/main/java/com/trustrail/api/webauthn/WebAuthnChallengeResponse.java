package com.trustrail.api.webauthn;

import java.util.UUID;

import com.fasterxml.jackson.databind.JsonNode;

public record WebAuthnChallengeResponse(UUID challengeId, JsonNode options) {
}
