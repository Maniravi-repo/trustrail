package com.trustrail.gateway;

import java.math.BigDecimal;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * Multi-node HA PostgreSQL implementation of {@link ExecutionLedger}.
 * Atomically locks hierarchical daily spending scopes in deterministic order
 * (GLOBAL -> ENTITY -> TENANT) and enqueues cloud confirmations inside the
 * same PostgreSQL transaction as execution outcome updates.
 */
@Component
@ConditionalOnProperty(name = "trustrail.gateway.ledger-mode", havingValue = "postgres")
public class JdbcExecutionLedger implements ExecutionLedger {

    private final JdbcTemplate jdbcTemplate;
    private final ConfirmationOutbox outbox;

    @Autowired
    public JdbcExecutionLedger(JdbcTemplate jdbcTemplate, ConfirmationOutbox outbox) {
        this.jdbcTemplate = jdbcTemplate;
        this.outbox = outbox;
    }

    /** Backwards-compatible constructor for tests focused strictly on ledger operations. */
    JdbcExecutionLedger(JdbcTemplate jdbcTemplate) {
        this(jdbcTemplate, new JdbcConfirmationOutbox(jdbcTemplate));
    }

    @Override
    @Transactional
    public boolean tryReserve(
            GatewayModels.LedgerEntry candidate,
            GatewayModels.SpendingCeilingPolicy ceilings,
            Instant now) {
        String entityId = candidate.entityId() == null || candidate.entityId().isBlank()
                ? "default" : candidate.entityId();

        // 1. Lock all three hierarchical scopes in deterministic order (GLOBAL -> ENTITY -> TENANT).
        lockScope("GLOBAL", "*", candidate.currency());
        lockScope("ENTITY", entityId, candidate.currency());
        lockScope("TENANT", candidate.tenantId(), candidate.currency());

        // 2. Enforce atomic one-time jti uniqueness.
        Boolean exists = jdbcTemplate.queryForObject(
                "SELECT EXISTS (SELECT 1 FROM gateway_ledger_entries WHERE jti = ?)",
                Boolean.class, candidate.jti());
        if (Boolean.TRUE.equals(exists)) {
            return false;
        }

        // 3. Enforce GLOBAL, ENTITY, and TENANT daily ceilings (holding FAILED until reconciled).
        Timestamp windowStart = Timestamp.from(now.minus(24, ChronoUnit.HOURS));
        BigDecimal globalSpent = sumWindow("""
                SELECT COALESCE(SUM(amount), 0) FROM gateway_ledger_entries
                WHERE currency = ? AND consumed_at > ?
                """, candidate.currency(), windowStart);
        if (globalSpent.add(candidate.amount()).compareTo(ceilings.globalDailyCeiling()) > 0) {
            throw new IllegalStateException("Local GLOBAL daily spending ceiling exceeded");
        }

        BigDecimal entitySpent = sumWindow("""
                SELECT COALESCE(SUM(amount), 0) FROM gateway_ledger_entries
                WHERE entity_id = ? AND currency = ? AND consumed_at > ?
                """, entityId, candidate.currency(), windowStart);
        if (entitySpent.add(candidate.amount()).compareTo(ceilings.entityDailyCeiling()) > 0) {
            throw new IllegalStateException("Local ENTITY daily spending ceiling exceeded for " + entityId);
        }

        BigDecimal tenantSpent = sumWindow("""
                SELECT COALESCE(SUM(amount), 0) FROM gateway_ledger_entries
                WHERE tenant_id = ? AND currency = ? AND consumed_at > ?
                """, candidate.tenantId(), candidate.currency(), windowStart);
        if (tenantSpent.add(candidate.amount()).compareTo(ceilings.tenantDailyCeiling()) > 0) {
            throw new IllegalStateException("Local TENANT daily spending ceiling exceeded for " + candidate.tenantId());
        }

        int inserted = jdbcTemplate.update("""
                INSERT INTO gateway_ledger_entries (
                    jti, tenant_id, entity_id, mandate_id, transaction_hash, amount, currency,
                    execution_reference, status, local_co_signature, local_key_id,
                    consumed_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (jti) DO NOTHING
                """,
                candidate.jti(), candidate.tenantId(), entityId, candidate.mandateId(), candidate.transactionHash(),
                candidate.amount(), candidate.currency(), candidate.executionReference(), candidate.status(),
                candidate.localCoSignature(), candidate.localKeyId(),
                Timestamp.from(candidate.consumedAt()), Timestamp.from(candidate.updatedAt()));
        return inserted == 1;
    }

    private void lockScope(String scopeType, String scopeId, String currency) {
        jdbcTemplate.update("""
                INSERT INTO gateway_scope_locks (scope_type, scope_id, currency)
                VALUES (?, ?, ?)
                ON CONFLICT (scope_type, scope_id, currency) DO NOTHING
                """, scopeType, scopeId, currency);
        jdbcTemplate.query("""
                SELECT scope_id FROM gateway_scope_locks
                WHERE scope_type = ? AND scope_id = ? AND currency = ?
                FOR UPDATE
                """, rs -> null, scopeType, scopeId, currency);
    }

    private BigDecimal sumWindow(String sql, Object... args) {
        BigDecimal total = jdbcTemplate.queryForObject(sql, BigDecimal.class, args);
        return total == null ? BigDecimal.ZERO : total;
    }

    @Override
    @Transactional
    public GatewayModels.LedgerEntry updateOutcome(String jti, String status, String executionReference) {
        int updated = jdbcTemplate.update("""
                UPDATE gateway_ledger_entries
                SET status = ?, execution_reference = ?, updated_at = now()
                WHERE jti = ?
                """, status, executionReference, jti);
        if (updated != 1) {
            throw new IllegalStateException("Ledger entry missing for jti=" + jti);
        }
        return find(jti).orElseThrow(() -> new IllegalStateException("Ledger entry disappeared for jti=" + jti));
    }

    @Override
    @Transactional
    public GatewayModels.LedgerEntry updateOutcomeAndEnqueueConfirm(
            String jti, String decisionId, String status, String executionReference, boolean enqueueConfirm) {
        GatewayModels.LedgerEntry updated = updateOutcome(jti, status, executionReference);
        if (enqueueConfirm) {
            outbox.enqueue(jti, decisionId, executionReference, status);
        }
        return updated;
    }

    @Override
    @Transactional
    public void advanceEpochs(String tenantId, long tenantEpoch, String mandateId, long mandateEpoch) {
        if (tenantId != null && !tenantId.isBlank() && tenantEpoch > 0) {
            upsertEpoch("TENANT", tenantId, tenantEpoch);
        }
        if (mandateId != null && !mandateId.isBlank() && mandateEpoch > 0) {
            upsertEpoch("MANDATE", mandateId, mandateEpoch);
        }
    }

    private void upsertEpoch(String scopeType, String scopeId, long epoch) {
        jdbcTemplate.update("""
                INSERT INTO gateway_epoch_floors (scope_type, scope_id, epoch_floor, updated_at)
                VALUES (?, ?, ?, now())
                ON CONFLICT (scope_type, scope_id) DO UPDATE SET
                    epoch_floor = GREATEST(gateway_epoch_floors.epoch_floor, EXCLUDED.epoch_floor),
                    updated_at = now()
                """, scopeType, scopeId, epoch);
    }

    @Override
    public long tenantEpochFloor(String tenantId) {
        return readEpoch("TENANT", tenantId);
    }

    @Override
    public long mandateEpochFloor(String mandateId) {
        return readEpoch("MANDATE", mandateId);
    }

    private long readEpoch(String scopeType, String scopeId) {
        List<Long> values = jdbcTemplate.query("""
                SELECT epoch_floor FROM gateway_epoch_floors
                WHERE scope_type = ? AND scope_id = ?
                """, (rs, n) -> rs.getLong(1), scopeType, scopeId);
        return values.isEmpty() ? 1L : values.getFirst();
    }

    @Override
    public Map<String, Long> allTenantEpochs() {
        return readAllEpochs("TENANT");
    }

    @Override
    public Map<String, Long> allMandateEpochs() {
        return readAllEpochs("MANDATE");
    }

    @Override
    @Transactional
    public void recordBeneficiaryState(String tenantId, GatewayModels.BeneficiaryState state) {
        List<GatewayModels.BeneficiaryState> currentRows = jdbcTemplate.query("""
                SELECT supplier_id, bank_account_id, account_fingerprint, account_version,
                       status, activates_at_epoch_seconds, updated_at_epoch_seconds
                FROM gateway_beneficiary_state
                WHERE tenant_id = ? AND bank_account_id = ?
                FOR UPDATE
                """, (rs, rowNum) -> new GatewayModels.BeneficiaryState(
                rs.getString("supplier_id"),
                rs.getString("bank_account_id"),
                rs.getString("account_fingerprint"),
                rs.getInt("account_version"),
                rs.getString("status"),
                rs.getLong("activates_at_epoch_seconds"),
                rs.getLong("updated_at_epoch_seconds")), tenantId, state.bankAccountId());
        if (!currentRows.isEmpty()) {
            GatewayModels.BeneficiaryState existing = currentRows.getFirst();
            boolean exactDuplicate = existing.accountVersion() == state.accountVersion()
                    && existing.supplierId().equals(state.supplierId())
                    && existing.accountFingerprint().equals(state.accountFingerprint())
                    && existing.status().equals(state.status())
                    && existing.activatesAtEpochSeconds() == state.activatesAtEpochSeconds();
            if (exactDuplicate) {
                return;
            }
            if ("REVOKED".equals(existing.status()) && !"REVOKED".equals(state.status())) {
                throw new IllegalStateException("Cannot revert a REVOKED beneficiary bank account");
            }
            if (state.accountVersion() < existing.accountVersion()) {
                throw new IllegalStateException("Stale beneficiary accountVersion rejected (cannot roll back)");
            }
            if (state.accountVersion() == existing.accountVersion() && !"REVOKED".equals(state.status())) {
                throw new IllegalStateException(
                        "Conflicting beneficiary update at same accountVersion=" + state.accountVersion());
            }
        }
        jdbcTemplate.update("""
                INSERT INTO gateway_beneficiary_state (
                    tenant_id, bank_account_id, supplier_id, account_fingerprint,
                    account_version, status, activates_at_epoch_seconds, updated_at_epoch_seconds, synced_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, now())
                ON CONFLICT (tenant_id, bank_account_id) DO UPDATE SET
                    supplier_id = EXCLUDED.supplier_id,
                    account_fingerprint = EXCLUDED.account_fingerprint,
                    account_version = EXCLUDED.account_version,
                    status = EXCLUDED.status,
                    activates_at_epoch_seconds = EXCLUDED.activates_at_epoch_seconds,
                    updated_at_epoch_seconds = EXCLUDED.updated_at_epoch_seconds,
                    synced_at = now()
                WHERE EXCLUDED.account_version > gateway_beneficiary_state.account_version
                   OR (EXCLUDED.account_version = gateway_beneficiary_state.account_version
                       AND EXCLUDED.status = 'REVOKED'
                       AND gateway_beneficiary_state.status <> 'REVOKED')
                """,
                tenantId, state.bankAccountId(), state.supplierId(), state.accountFingerprint(),
                state.accountVersion(), state.status(), state.activatesAtEpochSeconds(), state.updatedAtEpochSeconds());
    }

    @Override
    public Optional<GatewayModels.BeneficiaryState> findBeneficiaryState(String tenantId, String bankAccountId) {
        List<GatewayModels.BeneficiaryState> rows = jdbcTemplate.query("""
                SELECT supplier_id, bank_account_id, account_fingerprint, account_version,
                       status, activates_at_epoch_seconds, updated_at_epoch_seconds
                FROM gateway_beneficiary_state
                WHERE tenant_id = ? AND bank_account_id = ?
                """, (rs, rowNum) -> new GatewayModels.BeneficiaryState(
                rs.getString("supplier_id"),
                rs.getString("bank_account_id"),
                rs.getString("account_fingerprint"),
                rs.getInt("account_version"),
                rs.getString("status"),
                rs.getLong("activates_at_epoch_seconds"),
                rs.getLong("updated_at_epoch_seconds")), tenantId, bankAccountId);
        return rows.stream().findFirst();
    }

    @Override
    public Map<String, GatewayModels.BeneficiaryState> allBeneficiaryStates(String tenantId) {
        Map<String, GatewayModels.BeneficiaryState> result = new LinkedHashMap<>();
        jdbcTemplate.query("""
                SELECT supplier_id, bank_account_id, account_fingerprint, account_version,
                       status, activates_at_epoch_seconds, updated_at_epoch_seconds
                FROM gateway_beneficiary_state
                WHERE tenant_id = ?
                ORDER BY bank_account_id
                """, rs -> {
            GatewayModels.BeneficiaryState st = new GatewayModels.BeneficiaryState(
                    rs.getString("supplier_id"),
                    rs.getString("bank_account_id"),
                    rs.getString("account_fingerprint"),
                    rs.getInt("account_version"),
                    rs.getString("status"),
                    rs.getLong("activates_at_epoch_seconds"),
                    rs.getLong("updated_at_epoch_seconds"));
            result.put(st.bankAccountId(), st);
        }, tenantId);
        return result;
    }

    private Map<String, Long> readAllEpochs(String scopeType) {
        Map<String, Long> result = new LinkedHashMap<>();
        jdbcTemplate.query("""
                SELECT scope_id, epoch_floor FROM gateway_epoch_floors
                WHERE scope_type = ?
                ORDER BY scope_id
                """, rs -> {
            result.put(rs.getString("scope_id"), rs.getLong("epoch_floor"));
        }, scopeType);
        return result;
    }

    @Override
    public Optional<GatewayModels.LedgerEntry> find(String jti) {
        List<GatewayModels.LedgerEntry> rows = jdbcTemplate.query("""
                SELECT jti, tenant_id, entity_id, mandate_id, transaction_hash, amount, currency,
                       execution_reference, status, local_co_signature, local_key_id,
                       consumed_at, updated_at
                FROM gateway_ledger_entries
                WHERE jti = ?
                """, this::mapRow, jti);
        return rows.stream().findFirst();
    }

    @Override
    public Collection<GatewayModels.LedgerEntry> allEntries() {
        return jdbcTemplate.query("""
                SELECT jti, tenant_id, entity_id, mandate_id, transaction_hash, amount, currency,
                       execution_reference, status, local_co_signature, local_key_id,
                       consumed_at, updated_at
                FROM gateway_ledger_entries
                ORDER BY consumed_at DESC
                """, this::mapRow);
    }

    private GatewayModels.LedgerEntry mapRow(ResultSet rs, int rowNum) throws SQLException {
        return new GatewayModels.LedgerEntry(
                rs.getString("jti"),
                rs.getString("tenant_id"),
                rs.getString("entity_id"),
                rs.getString("mandate_id"),
                rs.getString("transaction_hash"),
                rs.getBigDecimal("amount"),
                rs.getString("currency").trim(),
                rs.getString("execution_reference"),
                rs.getString("status"),
                rs.getString("local_co_signature"),
                rs.getString("local_key_id"),
                rs.getTimestamp("consumed_at").toInstant(),
                rs.getTimestamp("updated_at").toInstant());
    }
}
