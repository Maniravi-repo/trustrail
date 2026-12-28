package com.trustrail.gateway;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.Collection;
import java.util.Map;
import java.util.Optional;

/**
 * Storage contract for the Customer Enforcement Authority ledger.
 * Local single-node mode uses DurableExecutionLedger; multi-node HA mode uses
 * JdbcExecutionLedger backed by customer PostgreSQL with hierarchical row locks
 * and transactional confirmation outbox persistence.
 */
public interface ExecutionLedger {

    default boolean tryReserve(GatewayModels.LedgerEntry candidate, BigDecimal dailyCeiling, Instant now) {
        return tryReserve(candidate, new GatewayModels.SpendingCeilingPolicy(dailyCeiling), now);
    }

    boolean tryReserve(
            GatewayModels.LedgerEntry candidate,
            GatewayModels.SpendingCeilingPolicy ceilings,
            Instant now);

    GatewayModels.LedgerEntry updateOutcome(String jti, String status, String executionReference);

    /**
     * Atomically updates the ledger entry outcome AND persists (or re-arms) its
     * confirmation outbox record in the same transaction when backed by PostgreSQL.
     */
    default GatewayModels.LedgerEntry updateOutcomeAndEnqueueConfirm(
            String jti, String decisionId, String status, String executionReference, boolean enqueueConfirm) {
        return updateOutcome(jti, status, executionReference);
    }

    void advanceEpochs(String tenantId, long tenantEpoch, String mandateId, long mandateEpoch);

    long tenantEpochFloor(String tenantId);

    long mandateEpochFloor(String mandateId);

    Map<String, Long> allTenantEpochs();

    Map<String, Long> allMandateEpochs();

    default void recordBeneficiaryState(String tenantId, GatewayModels.BeneficiaryState state) { }

    default Optional<GatewayModels.BeneficiaryState> findBeneficiaryState(String tenantId, String bankAccountId) {
        return Optional.empty();
    }

    default Map<String, GatewayModels.BeneficiaryState> allBeneficiaryStates(String tenantId) {
        return Map.of();
    }

    Optional<GatewayModels.LedgerEntry> find(String jti);

    Collection<GatewayModels.LedgerEntry> allEntries();
}
