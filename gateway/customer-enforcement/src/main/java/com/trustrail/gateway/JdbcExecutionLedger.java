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

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * Multi-node HA PostgreSQL implementation of ExecutionLedger.
 * Uses a single-writer row lock on gateway_ceiling_locks(tenant_id, currency)
 * so concurrent gateway replicas cannot overspend the local daily ceiling or
 * replay a jti receipt.
 */
@Component
@ConditionalOnProperty(name = "trustrail.gateway.ledger-mode", havingValue = "postgres")
public class JdbcExecutionLedger implements ExecutionLedger {

    private final JdbcTemplate jdbcTemplate;

    public JdbcExecutionLedger(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    private static final String GLOBAL_CEILING_SCOPE = "*";

    @Override
    @Transactional
    public boolean tryReserve(GatewayModels.LedgerEntry candidate, BigDecimal dailyCeiling, Instant now) {
        jdbcTemplate.update("""
                INSERT INTO gateway_ceiling_locks (tenant_id, currency)
                VALUES (?, ?)
                ON CONFLICT (tenant_id, currency) DO NOTHING
                """, GLOBAL_CEILING_SCOPE, candidate.currency());
        jdbcTemplate.query("""
                SELECT tenant_id FROM gateway_ceiling_locks
                WHERE tenant_id = ? AND currency = ?
                FOR UPDATE
                """, rs -> null, GLOBAL_CEILING_SCOPE, candidate.currency());

        Boolean exists = jdbcTemplate.queryForObject(
                "SELECT EXISTS (SELECT 1 FROM gateway_ledger_entries WHERE jti = ?)",
                Boolean.class, candidate.jti());
        if (Boolean.TRUE.equals(exists)) {
            return false;
        }

        Instant windowStart = now.minus(24, ChronoUnit.HOURS);
        // Global daily ceiling across ALL entries for this currency (never partitioned by token tenant_id).
        // Reservations are held regardless of self-reported FAILED status until independently reconciled.
        BigDecimal reservedLast24h = jdbcTemplate.queryForObject("""
                SELECT COALESCE(SUM(amount), 0)
                FROM gateway_ledger_entries
                WHERE currency = ?
                  AND consumed_at > ?
                """, BigDecimal.class, candidate.currency(), Timestamp.from(windowStart));
        BigDecimal current = reservedLast24h == null ? BigDecimal.ZERO : reservedLast24h;
        if (current.add(candidate.amount()).compareTo(dailyCeiling) > 0) {
            throw new IllegalStateException("Local customer daily spending ceiling exceeded");
        }

        int inserted = jdbcTemplate.update("""
                INSERT INTO gateway_ledger_entries (
                    jti, tenant_id, mandate_id, transaction_hash, amount, currency,
                    execution_reference, status, local_co_signature, local_key_id,
                    consumed_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (jti) DO NOTHING
                """,
                candidate.jti(), candidate.tenantId(), candidate.mandateId(), candidate.transactionHash(),
                candidate.amount(), candidate.currency(), candidate.executionReference(), candidate.status(),
                candidate.localCoSignature(), candidate.localKeyId(),
                Timestamp.from(candidate.consumedAt()), Timestamp.from(candidate.updatedAt()));
        return inserted == 1;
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
                SELECT jti, tenant_id, mandate_id, transaction_hash, amount, currency,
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
                SELECT jti, tenant_id, mandate_id, transaction_hash, amount, currency,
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
