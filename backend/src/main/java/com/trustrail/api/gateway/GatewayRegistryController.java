package com.trustrail.api.gateway;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.trustrail.api.audit.AuditChainWriter;
import com.trustrail.api.security.EndpointSecurityValidator;
import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantActorResolver;
import com.trustrail.api.security.TenantContext;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/v1/gateways")
public class GatewayRegistryController {

    private final TenantActorResolver actorResolver;
    private final JdbcTemplate jdbcTemplate;
    private final AuditChainWriter auditChainWriter;
    private final TenantContext tenantContext;
    private final EndpointSecurityValidator endpointValidator;

    public GatewayRegistryController(
            TenantActorResolver actorResolver,
            JdbcTemplate jdbcTemplate,
            AuditChainWriter auditChainWriter,
            TenantContext tenantContext) {
        this(actorResolver, jdbcTemplate, auditChainWriter, tenantContext,
                new EndpointSecurityValidator(false, ""));
    }

    @Autowired
    public GatewayRegistryController(
            TenantActorResolver actorResolver,
            JdbcTemplate jdbcTemplate,
            AuditChainWriter auditChainWriter,
            TenantContext tenantContext,
            EndpointSecurityValidator endpointValidator) {
        this.actorResolver = actorResolver;
        this.jdbcTemplate = jdbcTemplate;
        this.auditChainWriter = auditChainWriter;
        this.tenantContext = tenantContext;
        this.endpointValidator = endpointValidator;
    }

    public record RegisterGatewayRequest(
            @NotBlank @Size(max = 150) String gatewayId,
            @NotBlank @Size(max = 200) String name,
            @Size(max = 500) String endpointUrl) { }

    @GetMapping
    @Transactional(readOnly = true)
    public List<Map<String, Object>> list(@RequestHeader("X-Tenant-ID") UUID tenantId) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        actor.requireAnyRole("ADMIN", "FINANCE", "AUDITOR");
        tenantContext.setTenant(actor.tenantId());
        return jdbcTemplate.queryForList("""
                SELECT id, gateway_id AS "gatewayId", name, endpoint_url AS "endpointUrl",
                       status, last_synced_epoch AS "lastSyncedEpoch",
                       last_heartbeat_at AS "lastHeartbeatAt", created_at AS "createdAt"
                FROM gateway_instances
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                """, actor.tenantId());
    }

    @PostMapping
    @Transactional
    public ResponseEntity<Map<String, Object>> register(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @Valid @RequestBody RegisterGatewayRequest request) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        actor.requireAnyRole("ADMIN");
        tenantContext.setTenant(actor.tenantId());
        String normalizedEndpoint = normalizeAndValidateEndpointUrl(request.endpointUrl());
        UUID id;
        try {
            id = jdbcTemplate.queryForObject("""
                    INSERT INTO gateway_instances (tenant_id, gateway_id, name, endpoint_url, created_by)
                    VALUES (?, ?, ?, ?, ?)
                    RETURNING id
                    """, UUID.class, actor.tenantId(), request.gatewayId().trim(),
                    request.name().trim(), normalizedEndpoint, actor.userId());
        } catch (DuplicateKeyException exception) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Gateway ID already registered in tenant");
        }
        auditChainWriter.append(actor.tenantId(), actor.userId(),
                "GATEWAY_REGISTERED", "GATEWAY", id,
                Map.of("gatewayId", request.gatewayId().trim(), "name", request.name().trim()));
        return ResponseEntity.created(URI.create("/api/v1/gateways/" + id)).body(Map.of(
                "id", id,
                "gatewayId", request.gatewayId().trim(),
                "name", request.name().trim(),
                "status", "ACTIVE"));
    }

    @PostMapping("/{gatewayRowId}/disable")
    @Transactional
    public Map<String, Object> disable(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable UUID gatewayRowId) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        actor.requireAnyRole("ADMIN");
        tenantContext.setTenant(actor.tenantId());
        int updated = jdbcTemplate.update("""
                UPDATE gateway_instances SET status = 'DISABLED'
                WHERE tenant_id = ? AND id = ?
                """, actor.tenantId(), gatewayRowId);
        if (updated == 0) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Gateway instance not found in tenant");
        }
        auditChainWriter.append(actor.tenantId(), actor.userId(),
                "GATEWAY_DISABLED", "GATEWAY", gatewayRowId, Map.of("status", "DISABLED"));
        return Map.of("id", gatewayRowId, "status", "DISABLED");
    }

    private String normalizeAndValidateEndpointUrl(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return null;
        }
        try {
            return endpointValidator.validateAndNormalize(rawUrl).toString();
        } catch (IllegalArgumentException exception) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, exception.getMessage());
        }
    }
}
