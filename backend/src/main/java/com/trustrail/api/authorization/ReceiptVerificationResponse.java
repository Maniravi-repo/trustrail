package com.trustrail.api.authorization;

import java.util.UUID;

public record ReceiptVerificationResponse(UUID receiptId, boolean verified, String keyId, String message) {
}
