package com.trustrail.api.authorization;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.trustrail.api.audit.AuditChainWriter;
import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantContext;
import com.trustrail.api.webauthn.VerifiedWebAuthnAssertion;
import com.trustrail.api.webauthn.WebAuthnChallengeResponse;
import com.trustrail.api.webauthn.WebAuthnService;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Real two-session WebAuthn passkey resolution for UNKNOWN and bank-declined
 * FAILED execution states (F-04, F-15, N-03, N-05).
 * Step 1: First authorized approver signs a passkey assertion -> PENDING_SECOND_APPROVAL.
 * Step 2: A second DISTINCT authenticated approver signs their own passkey assertion
 *         over the exact same resolution + bankEvidenceRef -> COMPLETED.
 * Pending requests expire after {@code expires_at} (default 24h) and can be explicitly
 * rejected/cancelled via {@link #reject(TenantActor, UUID, String)}.
 * Neither approver may be the original transaction requester.
 */
@Service
public class ExecutionResolutionService {

    private final JdbcTemplate jdbcTemplate;
    private final WebAuthnService webAuthnService;
    private final AuditChainWriter auditChainWriter;
    private final TenantContext tenantContext;

    public ExecutionResolutionService(
            JdbcTemplate jdbcTemplate,
            WebAuthnService webAuthnService,
            AuditChainWriter auditChainWriter,
            TenantContext tenantContext) {
        this.jdbcTemplate = jdbcTemplate;
        this.webAuthnService = webAuthnService;
        this.auditChainWriter = auditChainWriter;
        this.tenantContext = tenantContext;
    }

    @Transactional
    public WebAuthnChallengeResponse startChallenge(
            TenantActor actor, UUID decisionId, String resolution, String bankEvidenceRef) {
        tenantContext.setTenant(actor.tenantId());
        actor.requireAnyRole("ADMIN", "FINANCE");
        Map<String, Object> target = lockResolvableExecution(actor, decisionId);
        UUID requestedBy = (UUID) target.get("requestedBy");
        if (requestedBy != null && requestedBy.equals(actor.userId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                    "The original transaction requester cannot resolve their own execution");
        }
        String payloadHash = resolutionHash(decisionId, resolution, bankEvidenceRef);
        return webAuthnService.startActionApproval(actor, payloadHash);
    }

    @Transactional
    public Map<String, Object> resolve(
            TenantActor actor, UUID decisionId, ExecutionResolutionRequest request) {
        tenantContext.setTenant(actor.tenantId());
        actor.requireAnyRole("ADMIN", "FINANCE");

        Map<String, Object> target = lockResolvableExecution(actor, decisionId);
        UUID requestedBy = (UUID) target.get("requestedBy");
        if (requestedBy != null && requestedBy.equals(actor.userId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                    "The original transaction requester cannot resolve their own execution");
        }

        String payloadHash = resolutionHash(decisionId, request.resolution(), request.bankEvidenceRef());
        VerifiedWebAuthnAssertion verified = webAuthnService.verifyActionApproval(
                actor, request.challengeId(), payloadHash, request.assertion());

        List<Map<String, Object>> existingRows = jdbcTemplate.query("""
                SELECT id, resolution, bank_evidence_ref, first_approver_id, status, expires_at
                FROM execution_resolution_requests
                WHERE tenant_id = ? AND authorization_request_id = ?
                  AND status IN ('PENDING_SECOND_APPROVAL', 'COMPLETED')
                FOR UPDATE
                """, (rs, n) -> {
            Map<String, Object> map = new LinkedHashMap<>();
            map.put("id", rs.getObject("id", UUID.class));
            map.put("resolution", rs.getString("resolution"));
            map.put("bankEvidenceRef", rs.getString("bank_evidence_ref"));
            map.put("firstApproverId", rs.getObject("first_approver_id", UUID.class));
            map.put("status", rs.getString("status"));
            java.sql.Timestamp exp = rs.getTimestamp("expires_at");
            map.put("expiresAt", exp == null ? null : exp.toInstant());
            return map;
        }, actor.tenantId(), decisionId);

        if (!existingRows.isEmpty()) {
            Map<String, Object> current = existingRows.getFirst();
            Instant expiresAt = (Instant) current.get("expiresAt");
            if ("PENDING_SECOND_APPROVAL".equals(current.get("status"))
                    && expiresAt != null && !expiresAt.isAfter(Instant.now())) {
                jdbcTemplate.update("""
                        UPDATE execution_resolution_requests
                        SET status = 'EXPIRED'
                        WHERE tenant_id = ? AND id = ? AND status = 'PENDING_SECOND_APPROVAL'
                        """, actor.tenantId(), current.get("id"));
                auditChainWriter.append(actor.tenantId(), actor.userId(),
                        "EXECUTION_RESOLUTION_EXPIRED", "AUTHORIZATION_REQUEST", decisionId,
                        Map.of("resolutionId", current.get("id")));
                throw new ResponseStatusException(HttpStatus.CONFLICT,
                        "Pending execution resolution expired; submit a new proposal");
            }
        }

        if (existingRows.isEmpty()) {
            UUID resolutionId = jdbcTemplate.queryForObject("""
                    INSERT INTO execution_resolution_requests (
                        tenant_id, authorization_request_id, resolution, bank_evidence_ref,
                        first_approver_id, first_challenge_id, status, expires_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 'PENDING_SECOND_APPROVAL', now() + interval '24 hours')
                    RETURNING id
                    """, UUID.class, actor.tenantId(), decisionId, request.resolution(),
                    request.bankEvidenceRef(), actor.userId(), verified.challengeId());
            auditChainWriter.append(actor.tenantId(), actor.userId(),
                    "EXECUTION_RESOLUTION_REQUESTED", "AUTHORIZATION_REQUEST", decisionId,
                    Map.of("resolutionId", resolutionId,
                            "resolution", request.resolution(),
                            "bankEvidenceRef", request.bankEvidenceRef()));
            return Map.of(
                    "resolutionId", resolutionId,
                    "decisionId", decisionId,
                    "status", "PENDING_SECOND_APPROVAL",
                    "firstApproverId", actor.userId(),
                    "bankEvidenceRef", request.bankEvidenceRef());
        }

        Map<String, Object> existing = existingRows.getFirst();
        if ("COMPLETED".equals(existing.get("status"))) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Execution was already resolved");
        }
        UUID firstApproverId = (UUID) existing.get("firstApproverId");
        if (actor.userId().equals(firstApproverId)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                    "A second distinct authenticated approver with a passkey is required");
        }
        if (!request.resolution().equals(existing.get("resolution"))
                || !request.bankEvidenceRef().equals(existing.get("bankEvidenceRef"))) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "Second approval must match the exact resolution and bankEvidenceRef proposed by the first approver");
        }

        boolean succeeded = "CONFIRMED_SUCCEEDED".equals(request.resolution());
        String newRequestStatus = succeeded ? "EXECUTED" : "EXECUTION_FAILED";
        String newExecutionStatus = succeeded ? "SUCCEEDED" : "FAILED";

        jdbcTemplate.update("""
                UPDATE execution_resolution_requests
                SET second_approver_id = ?, second_challenge_id = ?,
                    status = 'COMPLETED', completed_at = now()
                WHERE tenant_id = ? AND id = ? AND status = 'PENDING_SECOND_APPROVAL'
                """, actor.userId(), verified.challengeId(), actor.tenantId(), existing.get("id"));
        jdbcTemplate.update("""
                UPDATE authorization_requests SET status = ?
                WHERE tenant_id = ? AND id = ? AND status = 'CONSUMED'
                """, newRequestStatus, actor.tenantId(), decisionId);
        jdbcTemplate.update("""
                UPDATE execution_receipts SET execution_status = ?
                WHERE tenant_id = ? AND authorization_request_id = ?
                  AND execution_status IN ('UNKNOWN', 'FAILED')
                """, newExecutionStatus, actor.tenantId(), decisionId);

        auditChainWriter.append(actor.tenantId(), actor.userId(),
                "EXECUTION_MANUALLY_RESOLVED", "AUTHORIZATION_REQUEST", decisionId,
                Map.of("resolution", request.resolution(),
                        "bankEvidenceRef", request.bankEvidenceRef(),
                        "firstApproverId", firstApproverId,
                        "secondApproverId", actor.userId()));

        return Map.of(
                "decisionId", decisionId,
                "status", "COMPLETED",
                "requestStatus", newRequestStatus,
                "executionStatus", newExecutionStatus,
                "bankEvidenceRef", request.bankEvidenceRef(),
                "firstApproverId", firstApproverId,
                "secondApproverId", actor.userId(),
                "resolvedAt", Instant.now());
    }

    @Transactional
    public Map<String, Object> reject(TenantActor actor, UUID decisionId, String reason) {
        tenantContext.setTenant(actor.tenantId());
        actor.requireAnyRole("ADMIN", "FINANCE");
        if (reason == null || reason.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Rejection reason is required");
        }
        Map<String, Object> target = lockResolvableExecution(actor, decisionId);
        UUID requestedBy = (UUID) target.get("requestedBy");
        if (requestedBy != null && requestedBy.equals(actor.userId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                    "The original transaction requester cannot reject a resolution on their own execution");
        }
        List<UUID> updated = jdbcTemplate.query("""
                UPDATE execution_resolution_requests
                SET status = 'REJECTED', rejected_by = ?, rejection_reason = ?, rejected_at = now()
                WHERE tenant_id = ? AND authorization_request_id = ?
                  AND status = 'PENDING_SECOND_APPROVAL'
                RETURNING id
                """, (rs, n) -> rs.getObject("id", UUID.class),
                actor.userId(), reason.trim(), actor.tenantId(), decisionId);
        if (updated.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND,
                    "No pending execution resolution request found for decision");
        }
        UUID resolutionId = updated.getFirst();
        auditChainWriter.append(actor.tenantId(), actor.userId(),
                "EXECUTION_RESOLUTION_REJECTED", "AUTHORIZATION_REQUEST", decisionId,
                Map.of("resolutionId", resolutionId, "reason", reason.trim()));
        return Map.of(
                "resolutionId", resolutionId,
                "decisionId", decisionId,
                "status", "REJECTED",
                "rejectedBy", actor.userId(),
                "reason", reason.trim(),
                "rejectedAt", Instant.now());
    }

    private Map<String, Object> lockResolvableExecution(TenantActor actor, UUID decisionId) {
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
        String execStatus = String.valueOf(row.get("executionStatus"));
        if (!"CONSUMED".equals(row.get("status"))
                || (!"UNKNOWN".equals(execStatus) && !"FAILED".equals(execStatus))) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "Only CONSUMED executions with status UNKNOWN or FAILED can be manually resolved");
        }
        return row;
    }

    public static String resolutionHash(UUID decisionId, String resolution, String bankEvidenceRef) {
        String input = "TRUSTRAIL:RESOLVE:V1:" + decisionId + ":" + resolution + ":" + bankEvidenceRef;
        try {
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(input.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }
}
