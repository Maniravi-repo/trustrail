package com.trustrail.api.security;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

import com.trustrail.api.audit.AuditChainWriter;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class EmergencyLockdownService {

    private final JdbcTemplate jdbcTemplate;
    private final AuditChainWriter auditChainWriter;
    private final SecurityIncidentService incidentService;
    private final GatewayRevocationPushService revocationPushService;
    private final TenantContext tenantContext;

    public EmergencyLockdownService(
            JdbcTemplate jdbcTemplate,
            AuditChainWriter auditChainWriter,
            SecurityIncidentService incidentService,
            GatewayRevocationPushService revocationPushService,
            TenantContext tenantContext) {
        this.jdbcTemplate = jdbcTemplate;
        this.auditChainWriter = auditChainWriter;
        this.incidentService = incidentService;
        this.revocationPushService = revocationPushService;
        this.tenantContext = tenantContext;
    }

    @Transactional
    public EmergencyFreezeResponse freeze(TenantActor actor, EmergencyFreezeRequest request) {
        tenantContext.setTenant(actor.tenantId());
        actor.requireAnyRole("ADMIN");

        int affected;
        String targetRef;
        UUID resourceId;
        long revokedMandateEpoch = 0L;

        switch (request.targetType()) {
            case "TENANT" -> {
                // Keep tenant ACTIVE so admins can still inspect audit/reconciliation,
                // while revoking all active mandates and failing all feeds closed.
                int mandatesRevoked = jdbcTemplate.update("""
                        UPDATE mandates
                        SET status = 'REVOKED', revocation_epoch = revocation_epoch + 1
                        WHERE tenant_id = ? AND status = 'ACTIVE'
                        """, actor.tenantId());
                int feedsFrozen = jdbcTemplate.update("""
                        UPDATE reconciliation_feeds
                        SET feed_health = 'FAILED', updated_at = now()
                        WHERE tenant_id = ?
                        """, actor.tenantId());
                affected = mandatesRevoked + feedsFrozen;
                targetRef = actor.tenantId().toString();
                resourceId = actor.tenantId();
            }
            case "AGENT" -> {
                UUID agentId = requireTargetId(request.targetId(), "AGENT");
                affected = jdbcTemplate.update("""
                        UPDATE agents SET status = 'REVOKED', revoked_at = now()
                        WHERE tenant_id = ? AND id = ? AND status <> 'REVOKED'
                        """, actor.tenantId(), agentId);
                jdbcTemplate.update("""
                        UPDATE agent_credentials SET status = 'REVOKED'
                        WHERE tenant_id = ? AND agent_id = ? AND status = 'ACTIVE'
                        """, actor.tenantId(), agentId);
                targetRef = agentId.toString();
                resourceId = agentId;
            }
            case "MANDATE" -> {
                UUID mandateId = requireTargetId(request.targetId(), "MANDATE");
                java.util.List<Long> epochs = jdbcTemplate.query("""
                        UPDATE mandates
                        SET status = 'REVOKED', revocation_epoch = revocation_epoch + 1
                        WHERE tenant_id = ? AND id = ? AND status = 'ACTIVE'
                        RETURNING revocation_epoch
                        """, (rs, rowNum) -> rs.getLong("revocation_epoch"), actor.tenantId(), mandateId);
                affected = epochs.size();
                if (!epochs.isEmpty()) {
                    revokedMandateEpoch = epochs.getFirst();
                } else {
                    Long existingEpoch = jdbcTemplate.queryForList("""
                            SELECT revocation_epoch FROM mandates WHERE tenant_id = ? AND id = ?
                            """, Long.class, actor.tenantId(), mandateId).stream().findFirst().orElse(0L);
                    revokedMandateEpoch = existingEpoch == null ? 0L : existingEpoch;
                }
                targetRef = mandateId.toString();
                resourceId = mandateId;
            }
            case "SUPPLIER" -> {
                UUID supplierId = requireTargetId(request.targetId(), "SUPPLIER");
                affected = jdbcTemplate.update("""
                        UPDATE suppliers SET status = 'BLOCKED'
                        WHERE tenant_id = ? AND id = ? AND status = 'ACTIVE'
                        """, actor.tenantId(), supplierId);
                targetRef = supplierId.toString();
                resourceId = supplierId;
            }
            case "INTEGRATION" -> {
                if (request.integrationClientId() == null || request.integrationClientId().isBlank()) {
                    throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                            "integrationClientId is required when targetType is INTEGRATION");
                }
                affected = jdbcTemplate.update("""
                        UPDATE integration_clients SET status = 'SUSPENDED'
                        WHERE tenant_id = ? AND client_id = ? AND status = 'ACTIVE'
                        """, actor.tenantId(), request.integrationClientId().trim());
                targetRef = request.integrationClientId().trim();
                resourceId = actor.tenantId();
            }
            default -> throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unsupported freeze targetType");
        }

        Long newTenantEpoch = jdbcTemplate.queryForObject("""
                UPDATE tenants SET revocation_epoch = revocation_epoch + 1, updated_at = now()
                WHERE id = ?
                RETURNING revocation_epoch
                """, Long.class, actor.tenantId());

        Instant frozenAt = Instant.now();
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("targetType", request.targetType());
        payload.put("targetReference", targetRef);
        payload.put("newTenantRevocationEpoch", newTenantEpoch);
        payload.put("affectedRecords", affected);
        payload.put("reason", request.reason());
        auditChainWriter.append(actor.tenantId(), actor.userId(),
                "EMERGENCY_LOCKDOWN", request.targetType(), resourceId, payload);
        incidentService.recordIncidentWithAlert(
                actor.tenantId(), "CRITICAL", "EMERGENCY_LOCKDOWN",
                "Emergency freeze triggered for " + request.targetType() + " (" + targetRef + ")",
                request.reason(), request.targetType(), resourceId);
        revocationPushService.pushRevocation(
                actor.tenantId(),
                newTenantEpoch == null ? 1L : newTenantEpoch,
                "MANDATE".equals(request.targetType()) ? targetRef : null,
                "MANDATE".equals(request.targetType()) ? revokedMandateEpoch : 0L);

        return new EmergencyFreezeResponse(
                request.targetType(), targetRef,
                newTenantEpoch == null ? 1L : newTenantEpoch,
                affected, request.reason(), frozenAt);
    }

    private static UUID requireTargetId(UUID targetId, String targetType) {
        if (targetId == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "targetId is required when targetType is " + targetType);
        }
        return targetId;
    }
}
