package com.trustrail.api.authorization;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record AuthorizationDecisionResponse(
        UUID decisionId,
        String decision,
        List<String> reasonCodes,
        String transactionHash,
        UUID approvalRequestId,
        String authorizationToken,
        Instant expiresAt,
        DecisionReceipt receipt,
        Instant issuedAt) {
}
