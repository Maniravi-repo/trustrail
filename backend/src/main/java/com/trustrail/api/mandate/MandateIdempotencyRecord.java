package com.trustrail.api.mandate;

import java.util.UUID;

public record MandateIdempotencyRecord(String requestHash, UUID mandateId) {
}
