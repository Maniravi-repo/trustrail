package com.trustrail.api.reconciliation;

import java.util.List;
import java.util.UUID;

public record ReconciliationBatchResponse(
        String rail,
        String feedHealth,
        String cursor,
        boolean balanceReconciled,
        int matchedCount,
        int unmatchedCount,
        int mismatchedCount,
        List<EventSummary> events) {

    public record EventSummary(
            UUID id,
            String bankTxRef,
            String classification,
            UUID matchedDecisionId,
            String detail) { }
}
