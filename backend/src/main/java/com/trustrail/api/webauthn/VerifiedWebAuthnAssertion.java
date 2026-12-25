package com.trustrail.api.webauthn;

import java.util.UUID;

public record VerifiedWebAuthnAssertion(UUID challengeId, String credentialId, String assertionJson) {
}
