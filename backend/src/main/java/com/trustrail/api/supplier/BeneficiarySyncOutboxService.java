package com.trustrail.api.supplier;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.trustrail.api.authorization.DecisionSigner;
import com.trustrail.api.authorization.TenantDecisionSignerResolver;
import com.trustrail.api.security.GatewayRevocationPushService;
import com.trustrail.api.security.TenantContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Transactional outbox for durable, explicitly acknowledged, retryable
 * beneficiary-state synchronization from TrustRail Cloud to registered
 * customer enforcement gateways.
 */
@Service
public class BeneficiarySyncOutboxService {

    private static final Logger LOGGER = LoggerFactory.getLogger(BeneficiarySyncOutboxService.class);
    private static final long INITIAL_BACKOFF_SECONDS = 30L;
    private static final long MAX_BACKOFF_SECONDS = 3600L;

    public record OutboxItem(
            UUID id,
            UUID tenantId,
            String gatewayId,
            String endpointUrl,
            UUID supplierId,
            UUID bankAccountId,
            String accountFingerprint,
            int accountVersion,
            String status,
            long activatesAtEpochSeconds,
            long updatedAtEpochSeconds,
            String syncStatus,
            int attempts,
            int maxAttempts,
            Instant nextAttemptAt,
            String lastError,
            Instant acknowledgedAt) { }

    private final JdbcTemplate jdbcTemplate;
    private final TenantContext tenantContext;
    private final GatewayRevocationPushService pushService;
    private final TenantDecisionSignerResolver signerResolver;
    private final ObjectMapper objectMapper;
    private final int defaultMaxAttempts;

    @Autowired
    public BeneficiarySyncOutboxService(
            JdbcTemplate jdbcTemplate,
            TenantContext tenantContext,
            GatewayRevocationPushService pushService,
            TenantDecisionSignerResolver signerResolver,
            ObjectMapper objectMapper,
            @Value("${trustrail.gateway.beneficiary-sync.max-attempts:8}") int defaultMaxAttempts) {
        this.jdbcTemplate = jdbcTemplate;
        this.tenantContext = tenantContext;
        this.pushService = pushService;
        this.signerResolver = signerResolver;
        this.objectMapper = objectMapper;
        this.defaultMaxAttempts = Math.max(1, defaultMaxAttempts);
    }

    /**
     * Atomically enqueues one PENDING sync event per active registered gateway
     * inside the caller's database transaction.
     */
    public int enqueueForTenantGateways(
            UUID tenantId, BankAccountRecord account, String status, Instant updatedAt) {
        tenantContext.setTenant(tenantId);
        List<Map<String, Object>> gateways = jdbcTemplate.queryForList("""
                SELECT gateway_id, endpoint_url
                FROM gateway_instances
                WHERE tenant_id = ? AND status = 'ACTIVE' AND endpoint_url IS NOT NULL
                """, tenantId);
        long activatesEpoch = "ACTIVE".equals(status) && account.activatesAt() != null
                ? account.activatesAt().getEpochSecond()
                : 0L;
        long updatedEpoch = updatedAt == null ? Instant.now().getEpochSecond() : updatedAt.getEpochSecond();
        int enqueued = 0;
        for (Map<String, Object> gw : gateways) {
            String gatewayId = String.valueOf(gw.get("gateway_id"));
            String endpointUrl = String.valueOf(gw.get("endpoint_url")).trim().replaceAll("/+$", "");
            int inserted = jdbcTemplate.update("""
                    INSERT INTO beneficiary_sync_outbox (
                        tenant_id, gateway_id, endpoint_url, supplier_id, bank_account_id,
                        account_fingerprint, account_version, status,
                        activates_at_epoch_seconds, updated_at_epoch_seconds,
                        sync_status, attempts, max_attempts, next_attempt_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', 0, ?, now())
                    ON CONFLICT (tenant_id, gateway_id, bank_account_id, account_version, status) DO NOTHING
                    """,
                    tenantId, gatewayId, endpointUrl, account.supplierId(), account.id(),
                    account.accountFingerprint(), account.accountVersion(), status,
                    activatesEpoch, updatedEpoch, defaultMaxAttempts);
            enqueued += inserted;
        }
        return enqueued;
    }

    /**
     * Atomically claims due PENDING rows (SKIP LOCKED), delivers each signed
     * update, requires explicit gateway acknowledgment before marking SENT,
     * and applies bounded exponential backoff / DEAD_LETTER + alert on failure.
     */
    @Transactional
    public Map<String, Integer> processPending(UUID tenantId, int limit, Instant now) {
        return processPendingInternal(tenantId, null, limit, now);
    }

    @Transactional
    public Map<String, Integer> processPendingForAccount(UUID tenantId, UUID bankAccountId, int limit, Instant now) {
        return processPendingInternal(tenantId, bankAccountId, limit, now);
    }

    private Map<String, Integer> processPendingInternal(
            UUID tenantId, UUID bankAccountId, int limit, Instant now) {
        tenantContext.setTenant(tenantId);
        int bounded = Math.min(Math.max(limit, 1), 100);
        Timestamp nowTs = Timestamp.from(now == null ? Instant.now() : now);

        List<OutboxItem> claimed = bankAccountId == null
                ? jdbcTemplate.query("""
                        WITH claimed AS (
                            SELECT id FROM beneficiary_sync_outbox
                            WHERE tenant_id = ? AND sync_status = 'PENDING' AND next_attempt_at <= ?
                            ORDER BY next_attempt_at ASC, created_at ASC
                            LIMIT ?
                            FOR UPDATE SKIP LOCKED
                        )
                        UPDATE beneficiary_sync_outbox o
                        SET attempts = o.attempts + 1, updated_at = ?
                        FROM claimed c
                        WHERE o.id = c.id
                        RETURNING o.id, o.tenant_id, o.gateway_id, o.endpoint_url, o.supplier_id,
                                  o.bank_account_id, o.account_fingerprint, o.account_version, o.status,
                                  o.activates_at_epoch_seconds, o.updated_at_epoch_seconds,
                                  o.sync_status, o.attempts, o.max_attempts, o.next_attempt_at,
                                  o.last_error, o.acknowledged_at
                        """, this::mapRow, tenantId, nowTs, bounded, nowTs)
                : jdbcTemplate.query("""
                        WITH claimed AS (
                            SELECT id FROM beneficiary_sync_outbox
                            WHERE tenant_id = ? AND bank_account_id = ?
                              AND sync_status = 'PENDING' AND next_attempt_at <= ?
                            ORDER BY next_attempt_at ASC, created_at ASC
                            LIMIT ?
                            FOR UPDATE SKIP LOCKED
                        )
                        UPDATE beneficiary_sync_outbox o
                        SET attempts = o.attempts + 1, updated_at = ?
                        FROM claimed c
                        WHERE o.id = c.id
                        RETURNING o.id, o.tenant_id, o.gateway_id, o.endpoint_url, o.supplier_id,
                                  o.bank_account_id, o.account_fingerprint, o.account_version, o.status,
                                  o.activates_at_epoch_seconds, o.updated_at_epoch_seconds,
                                  o.sync_status, o.attempts, o.max_attempts, o.next_attempt_at,
                                  o.last_error, o.acknowledged_at
                        """, this::mapRow, tenantId, bankAccountId, nowTs, bounded, nowTs);

        int sent = 0;
        int retried = 0;
        int deadLettered = 0;
        DecisionSigner signer = claimed.isEmpty() ? null : signerResolver.resolveForTenant(tenantId);
        for (OutboxItem item : claimed) {
            GatewayRevocationPushService.DeliveryResult result = pushService.deliverBeneficiaryUpdateDetailed(
                    item.endpointUrl(), item.gatewayId(), item.tenantId().toString(),
                    item.supplierId().toString(), item.bankAccountId().toString(),
                    item.accountFingerprint(), item.accountVersion(), item.status(),
                    item.activatesAtEpochSeconds(), item.updatedAtEpochSeconds(), signer);
            if (result.acknowledged()) {
                jdbcTemplate.update("""
                        UPDATE beneficiary_sync_outbox
                        SET sync_status = 'SENT', acknowledged_at = ?, last_error = NULL, updated_at = ?
                        WHERE tenant_id = ? AND id = ?
                        """, nowTs, nowTs, tenantId, item.id());
                sent++;
            } else if (item.attempts() >= item.maxAttempts()) {
                String error = truncate(result.error(), 500);
                jdbcTemplate.update("""
                        UPDATE beneficiary_sync_outbox
                        SET sync_status = 'DEAD_LETTER', last_error = ?, updated_at = ?
                        WHERE tenant_id = ? AND id = ?
                        """, error, nowTs, tenantId, item.id());
                emitDeadLetterAlert(tenantId, item, error);
                deadLettered++;
            } else {
                long backoffSeconds = Math.min(
                        INITIAL_BACKOFF_SECONDS * (1L << Math.min(item.attempts() - 1, 10)),
                        MAX_BACKOFF_SECONDS);
                Timestamp nextAttempt = Timestamp.from(nowTs.toInstant().plusSeconds(backoffSeconds));
                jdbcTemplate.update("""
                        UPDATE beneficiary_sync_outbox
                        SET sync_status = 'PENDING', next_attempt_at = ?, last_error = ?, updated_at = ?
                        WHERE tenant_id = ? AND id = ?
                        """, nextAttempt, truncate(result.error(), 500), nowTs, tenantId, item.id());
                retried++;
            }
        }
        return Map.of("attempted", claimed.size(), "sent", sent, "retried", retried, "deadLettered", deadLettered);
    }

    @Transactional(readOnly = true)
    public String syncStatusForAccount(
            UUID tenantId, UUID bankAccountId, int accountVersion, String expectedStatus) {
        tenantContext.setTenant(tenantId);
        List<Map<String, Object>> rows = jdbcTemplate.queryForList("""
                SELECT sync_status, acknowledged_at
                FROM beneficiary_sync_outbox
                WHERE tenant_id = ? AND bank_account_id = ? AND account_version = ? AND status = ?
                """, tenantId, bankAccountId, accountVersion, expectedStatus);
        if (rows.isEmpty()) {
            return "NO_GATEWAYS";
        }
        boolean anyDeadLetter = false;
        boolean anyPending = false;
        for (Map<String, Object> row : rows) {
            String s = String.valueOf(row.get("sync_status"));
            if ("DEAD_LETTER".equals(s)) {
                anyDeadLetter = true;
            } else if ("PENDING".equals(s) || row.get("acknowledged_at") == null) {
                anyPending = true;
            }
        }
        if (anyDeadLetter) {
            return "DEAD_LETTER";
        }
        if (anyPending) {
            return "PENDING";
        }
        return "SYNCED";
    }

    public static boolean isPaymentReady(BankAccountRecord account, String syncStatus, Instant now) {
        return "ACTIVE".equals(account.status())
                && "VERIFIED".equals(account.verificationStatus())
                && "SYNCED".equals(syncStatus)
                && (account.activatesAt() == null || !account.activatesAt().isAfter(now));
    }

    @Transactional
    public boolean requeueDeadLetter(UUID tenantId, UUID outboxId) {
        tenantContext.setTenant(tenantId);
        return jdbcTemplate.update("""
                UPDATE beneficiary_sync_outbox
                SET sync_status = 'PENDING', attempts = 0, next_attempt_at = now(), updated_at = now()
                WHERE tenant_id = ? AND id = ? AND sync_status = 'DEAD_LETTER'
                """, tenantId, outboxId) == 1;
    }

    @Transactional(readOnly = true)
    public List<OutboxItem> listByAccount(UUID tenantId, UUID bankAccountId) {
        tenantContext.setTenant(tenantId);
        return jdbcTemplate.query("""
                SELECT id, tenant_id, gateway_id, endpoint_url, supplier_id, bank_account_id,
                       account_fingerprint, account_version, status,
                       activates_at_epoch_seconds, updated_at_epoch_seconds,
                       sync_status, attempts, max_attempts, next_attempt_at, last_error, acknowledged_at
                FROM beneficiary_sync_outbox
                WHERE tenant_id = ? AND bank_account_id = ?
                ORDER BY created_at DESC
                """, this::mapRow, tenantId, bankAccountId);
    }

    @Transactional(readOnly = true)
    public long deadLetterCount(UUID tenantId) {
        tenantContext.setTenant(tenantId);
        Long count = jdbcTemplate.queryForObject("""
                SELECT COUNT(*) FROM beneficiary_sync_outbox
                WHERE tenant_id = ? AND sync_status = 'DEAD_LETTER'
                """, Long.class, tenantId);
        return count == null ? 0L : count;
    }

    private void emitDeadLetterAlert(UUID tenantId, OutboxItem item, String error) {
        LOGGER.error("CRITICAL: beneficiary sync outbox entered DEAD_LETTER (id={}, gateway={}, bankAccount={}, status={}, err={})",
                item.id(), item.gatewayId(), item.bankAccountId(), item.status(), error);
        try {
            String title = "Beneficiary sync DEAD_LETTER for gateway " + item.gatewayId();
            String detail = "bankAccountId=" + item.bankAccountId() + ", version=" + item.accountVersion()
                    + ", status=" + item.status() + ", error=" + error;
            UUID incidentId = jdbcTemplate.queryForObject("""
                    INSERT INTO security_incidents (
                        tenant_id, severity, category, title, detail, resource_type, resource_id
                    ) VALUES (?, 'CRITICAL', 'BENEFICIARY_SYNC_DEAD_LETTER', ?, ?, 'SUPPLIER_BANK_ACCOUNT', ?)
                    RETURNING id
                    """, UUID.class, tenantId, title, detail, item.bankAccountId());
            Map<String, Object> alertPayload = new LinkedHashMap<>();
            alertPayload.put("outboxId", item.id().toString());
            alertPayload.put("gatewayId", item.gatewayId());
            alertPayload.put("supplierId", item.supplierId().toString());
            alertPayload.put("bankAccountId", item.bankAccountId().toString());
            alertPayload.put("accountVersion", item.accountVersion());
            alertPayload.put("status", item.status());
            alertPayload.put("error", error);
            jdbcTemplate.update("""
                    INSERT INTO security_alerts (tenant_id, incident_id, channel, payload, status)
                    VALUES (?, ?, 'WEBHOOK', CAST(? AS jsonb), 'QUEUED')
                    """, tenantId, incidentId, objectMapper.writeValueAsString(alertPayload));
        } catch (Exception exception) {
            LOGGER.error("Failed to persist dead-letter security alert for outbox {}", item.id(), exception);
        }
    }

    private OutboxItem mapRow(java.sql.ResultSet rs, int rowNum) throws java.sql.SQLException {
        Timestamp ack = rs.getTimestamp("acknowledged_at");
        return new OutboxItem(
                rs.getObject("id", UUID.class),
                rs.getObject("tenant_id", UUID.class),
                rs.getString("gateway_id"),
                rs.getString("endpoint_url"),
                rs.getObject("supplier_id", UUID.class),
                rs.getObject("bank_account_id", UUID.class),
                rs.getString("account_fingerprint"),
                rs.getInt("account_version"),
                rs.getString("status"),
                rs.getLong("activates_at_epoch_seconds"),
                rs.getLong("updated_at_epoch_seconds"),
                rs.getString("sync_status"),
                rs.getInt("attempts"),
                rs.getInt("max_attempts"),
                rs.getTimestamp("next_attempt_at").toInstant(),
                rs.getString("last_error"),
                ack == null ? null : ack.toInstant());
    }

    private static String truncate(String value, int maxLen) {
        if (value == null) {
            return null;
        }
        return value.length() <= maxLen ? value : value.substring(0, maxLen);
    }
}
