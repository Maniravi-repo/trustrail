package com.trustrail.api.authorization;

import java.util.UUID;

import jakarta.validation.constraints.NotNull;

public record ReceiptVerifyRequest(@NotNull UUID receiptId) {
}
