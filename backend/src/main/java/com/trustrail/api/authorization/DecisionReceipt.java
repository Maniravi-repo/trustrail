package com.trustrail.api.authorization;

import java.util.Map;
import java.util.UUID;

public record DecisionReceipt(UUID receiptId, Map<String, Object> payload, String signature, String keyId) {
}
