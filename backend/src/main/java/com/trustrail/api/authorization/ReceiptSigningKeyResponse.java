package com.trustrail.api.authorization;

import java.time.Instant;

public record ReceiptSigningKeyResponse(
        String keyId, String algorithm, String publicKeyX509Base64, Instant createdAt, Instant retiredAt) {
}
