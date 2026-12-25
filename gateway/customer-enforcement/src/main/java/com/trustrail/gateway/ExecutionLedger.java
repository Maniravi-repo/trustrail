package com.trustrail.gateway;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.Collection;
import java.util.Map;
import java.util.Optional;

/**
 * Storage contract for the Customer Enforcement Authority ledger.
 * Local single-node mode uses DurableExecutionLedger; multi-node HA mode uses
 * JdbcExecutionLedger backed by customer PostgreSQL with row-level locking.
 */
public interface ExecutionLedger {

    boolean tryReserve(GatewayModels.LedgerEntry candidate, BigDecimal dailyCeiling, Instant now);

    GatewayModels.LedgerEntry updateOutcome(String jti, String status, String executionReference);

    void advanceEpochs(String tenantId, long tenantEpoch, String mandateId, long mandateEpoch);

    long tenantEpochFloor(String tenantId);

    long mandateEpochFloor(String mandateId);

    Map<String, Long> allTenantEpochs();

    Map<String, Long> allMandateEpochs();

    Optional<GatewayModels.LedgerEntry> find(String jti);

    Collection<GatewayModels.LedgerEntry> allEntries();
}
