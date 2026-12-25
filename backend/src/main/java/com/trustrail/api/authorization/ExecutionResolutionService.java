package com.trustrail.api.authorization;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.trustrail.api.audit.AuditChainWriter;
import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantContext;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Dual-control manual resolution for UNKNOWN execution states.
 * Prevents permanent budget starvation without permitting single-actor or
 * evidence-free release of spending reservations.
 */
@Service
public class ExecutionResolutionService {

    private final JdbcTemplate jdbcTemplate;
    private final AuditChainWriter auditChainWriter;
    private final TenantContext tenantContext;

    public ExecutionResolutionService(
            JdbcTemplate jdbcTemplate,
            AuditChainWriter auditChainWriter,
            TenantContext tenantContext) {
        this.jdbcTemplate = jdbcTemplate;
        this.auditChainWriter = auditChainWriter;
        this.tenantContext = tenantContext;
    }

    @Transactional
    public Map<String, Object> resolve(
            TenantActor actor, UUID decisionId, ExecutionResolutionRequest request) {
        tenantContext.setTenant(actor.tenantId());
        actor.requireAnyRole("ADMIN", "FINANCE");

        if (actor.userId().equals(request.secondApproverId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                    "Manual UNKNOWN resolution requires a distinct second approver");
        }
        Boolean validSecondApprover = jdbcTemplate.queryForObject("""
                SELECT EXISTS (
                  SELECT 1 FROM users
                  WHERE tenant_id = ? AND id = ? AND status = 'ACTIVE'
                    AND role IN ('ADMIN', 'FINANCE', 'APPROVER')
                )
                """, Boolean.class, actor.tenantId(), request.secondApproverId());
        if (!Boolean.TRUE.equals(validSecondApprover)) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,
                    "secondApproverId must reference an active authorized approver in this tenant");
        }

        List<Map<String, Object>> rows = jdbcTemplate.query("""
                SELECT ar.status, ar.requested_by, er.execution_status
                FROM authorization_requests ar
                JOIN execution_receipts er
                  ON er.tenant_id = ar.tenant_id AND er.authorization_request_id = ar.id
                WHERE ar.tenant_id = ? AND ar.id = ?
                FOR UPDATE OF ar, er
                """, (rs, n) -> {
            Map<String, Object> map = new LinkedHashMap<>();
            map.put("status", rs.getString("status"));
            map.put("requestedBy", rs.getObject("requested_by", UUID.class));
            map.put("executionStatus", rs.getString("execution_status"));
            return map;
        }, actor.tenantId(), decisionId);
        if (rows.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Execution record not found in tenant");
        }
        Map<String, Object> row = rows.getFirst();
        if (!"CONSUMED".equals(row.get("status")) || !"UNKNOWN".equals(row.get("executionStatus"))) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "Only CONSUMED executions with status UNKNOWN can be manually resolved");
        }
        UUID requestedBy = (UUID) row.get("requestedBy");
        if (requestedBy != null && (requestedBy.equals(actor.userId()) || requestedBy.equals(request.secondApproverId()))) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                    "The original transaction requester cannot resolve their own UNKNOWN execution");
        }

        boolean succeeded = "CONFIRMED_SUCCEEDED".equals(request.resolution());
        String newRequestStatus = succeeded ? "EXECUTED" : "EXECUTION_FAILED";
        String newExecutionStatus = succeeded ? "SUCCEEDED" : "FAILED";

        jdbcTemplate.update("""
                UPDATE authorization_requests SET status = ?
                WHERE tenant_id = ? AND id = ? AND status = 'CONSUMED'
                """, newRequestStatus, actor.tenantId(), decisionId);
        jdbcTemplate.update("""
                UPDATE execution_receipts SET execution_status = ?
                WHERE tenant_id = ? AND authorization_request_id = ? AND execution_status = 'UNKNOWN'
                """, newExecutionStatus, actor.tenantId(), decisionId);

        auditChainWriter.append(actor.tenantId(), actor.userId(),
                "EXECUTION_MANUALLY_RESOLVED", "AUTHORIZATION_REQUEST", decisionId,
                Map.of("resolution", request.resolution(),
                        "bankEvidenceRef", request.bankEvidenceRef(),
                        "secondApproverId", request.secondApproverId()));

        return Map.of(
                "decisionId", decisionId,
                "requestStatus", newRequestStatus,
                "executionStatus", newExecutionStatus,
                "bankEvidenceRef", request.bankEvidenceRef(),
                "resolvedAt", Instant.now());
    }
}
