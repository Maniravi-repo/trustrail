package com.trustrail.api.security;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.trustrail.api.audit.AuditChainWriter;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class SecurityIncidentService {

    private final JdbcTemplate jdbcTemplate;
    private final AuditChainWriter auditChainWriter;
    private final TenantContext tenantContext;
    private final ObjectMapper objectMapper;

    public SecurityIncidentService(
            JdbcTemplate jdbcTemplate,
            AuditChainWriter auditChainWriter,
            TenantContext tenantContext,
            ObjectMapper objectMapper) {
        this.jdbcTemplate = jdbcTemplate;
        this.auditChainWriter = auditChainWriter;
        this.tenantContext = tenantContext;
        this.objectMapper = objectMapper;
    }

    public UUID recordIncidentWithAlert(
            UUID tenantId, String severity, String category, String title,
            String detail, String resourceType, UUID resourceId) {
        UUID incidentId = jdbcTemplate.queryForObject("""
                INSERT INTO security_incidents (
                    tenant_id, severity, category, title, detail, resource_type, resource_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                RETURNING id
                """, UUID.class, tenantId, severity, category, title, detail, resourceType, resourceId);

        String alertJson;
        try {
            alertJson = objectMapper.writeValueAsString(Map.of(
                    "incidentId", incidentId,
                    "severity", severity,
                    "category", category,
                    "title", title,
                    "detail", detail == null ? "" : detail));
        } catch (JsonProcessingException exception) {
            throw new IllegalStateException("Could not serialize alert payload", exception);
        }
        jdbcTemplate.update("""
                INSERT INTO security_alerts (tenant_id, incident_id, channel, payload, status)
                VALUES (?, ?, 'WEBHOOK', CAST(? AS jsonb), 'QUEUED')
                """, tenantId, incidentId, alertJson);
        return incidentId;
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listIncidents(TenantActor actor, int limit) {
        tenantContext.setTenant(actor.tenantId());
        actor.requireAnyRole("ADMIN", "FINANCE", "AUDITOR");
        return jdbcTemplate.queryForList("""
                SELECT id, severity, category, title, detail, status,
                       resource_type AS "resourceType", resource_id AS "resourceId",
                       created_at AS "createdAt", resolved_at AS "resolvedAt", resolved_by AS "resolvedBy"
                FROM security_incidents
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                LIMIT ?
                """, actor.tenantId(), Math.min(Math.max(limit, 1), 200));
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listAlerts(TenantActor actor, int limit) {
        tenantContext.setTenant(actor.tenantId());
        actor.requireAnyRole("ADMIN", "FINANCE", "AUDITOR");
        return jdbcTemplate.queryForList("""
                SELECT id, incident_id AS "incidentId", channel, payload, status,
                       attempts, max_attempts AS "maxAttempts",
                       next_attempt_at AS "nextAttemptAt", last_error AS "lastError",
                       sent_at AS "sentAt", dead_lettered_at AS "deadLetteredAt",
                       created_at AS "createdAt"
                FROM security_alerts
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                LIMIT ?
                """, actor.tenantId(), Math.min(Math.max(limit, 1), 200));
    }

    @Transactional
    public Map<String, Object> resolveIncident(TenantActor actor, UUID incidentId, String note) {
        tenantContext.setTenant(actor.tenantId());
        actor.requireAnyRole("ADMIN");
        int updated = jdbcTemplate.update("""
                UPDATE security_incidents
                SET status = 'RESOLVED', resolved_at = now(), resolved_by = ?
                WHERE tenant_id = ? AND id = ? AND status <> 'RESOLVED'
                """, actor.userId(), actor.tenantId(), incidentId);
        if (updated == 0) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Open incident not found in tenant");
        }
        auditChainWriter.append(actor.tenantId(), actor.userId(),
                "SECURITY_INCIDENT_RESOLVED", "SECURITY_INCIDENT", incidentId,
                Map.of("note", note == null ? "" : note));
        return Map.of("incidentId", incidentId, "status", "RESOLVED", "resolvedAt", Instant.now());
    }
}
