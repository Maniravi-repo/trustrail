package com.trustrail.api.authorization;

import java.math.BigDecimal;
import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.trustrail.api.audit.AuditChainWriter;
import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantActorResolver;
import com.trustrail.api.security.TenantContext;
import jakarta.validation.Valid;
import jakarta.validation.constraints.DecimalMin;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/v1/obligations")
public class BusinessObligationController {

    private final TenantActorResolver actorResolver;
    private final JdbcTemplate jdbcTemplate;
    private final AuditChainWriter auditChainWriter;
    private final TenantContext tenantContext;

    public BusinessObligationController(
            TenantActorResolver actorResolver,
            JdbcTemplate jdbcTemplate,
            AuditChainWriter auditChainWriter,
            TenantContext tenantContext) {
        this.actorResolver = actorResolver;
        this.jdbcTemplate = jdbcTemplate;
        this.auditChainWriter = auditChainWriter;
        this.tenantContext = tenantContext;
    }

    public record CreateObligationRequest(
            @NotNull UUID supplierId,
            @NotBlank @Size(max = 150) String invoiceReference,
            @Size(max = 40) String billingPeriod,
            @Size(max = 60) String milestoneKey,
            @NotNull @DecimalMin(value = "0.0001") BigDecimal originalAmount,
            @NotBlank @Pattern(regexp = "[A-Z]{3}") String currency) { }

    @GetMapping
    @Transactional(readOnly = true)
    public List<Map<String, Object>> list(@RequestHeader("X-Tenant-ID") UUID tenantId) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        actor.requireAnyRole("ADMIN", "FINANCE", "AUDITOR");
        tenantContext.setTenant(actor.tenantId());
        return jdbcTemplate.queryForList("""
                SELECT id, supplier_id AS "supplierId",
                       normalized_invoice_ref AS "normalizedInvoiceRef",
                       billing_period AS "billingPeriod",
                       milestone_key AS "milestoneKey",
                       original_amount AS "originalAmount",
                       currency, status, created_at AS "createdAt"
                FROM business_obligations
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                """, actor.tenantId());
    }

    @PostMapping
    @Transactional
    public ResponseEntity<Map<String, Object>> create(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @Valid @RequestBody CreateObligationRequest request) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        actor.requireAnyRole("ADMIN", "FINANCE");
        tenantContext.setTenant(actor.tenantId());

        String normalized = CanonicalJson.normalizeInvoiceReference(request.invoiceReference());
        if (normalized.isEmpty() || CanonicalJson.hasSuspiciousInvoiceCharacters(request.invoiceReference())) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,
                    "invoiceReference is empty or contains suspicious characters");
        }
        String billingPeriod = request.billingPeriod() == null || request.billingPeriod().isBlank()
                ? "ONE_TIME" : request.billingPeriod().trim().toUpperCase(java.util.Locale.ROOT);
        String milestoneKey = request.milestoneKey() == null || request.milestoneKey().isBlank()
                ? "FULL" : request.milestoneKey().trim().toUpperCase(java.util.Locale.ROOT);

        UUID id;
        try {
            id = jdbcTemplate.queryForObject("""
                    INSERT INTO business_obligations (
                        tenant_id, supplier_id, normalized_invoice_ref, billing_period,
                        milestone_key, original_amount, currency, created_by
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    RETURNING id
                    """, UUID.class, actor.tenantId(), request.supplierId(), normalized,
                    billingPeriod, milestoneKey, request.originalAmount(), request.currency(), actor.userId());
        } catch (DuplicateKeyException exception) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "Obligation already exists for supplier, normalized invoice, billing period, and milestone");
        }
        auditChainWriter.append(actor.tenantId(), actor.userId(),
                "BUSINESS_OBLIGATION_CREATED", "BUSINESS_OBLIGATION", id,
                Map.of("supplierId", request.supplierId(),
                        "normalizedInvoiceRef", normalized,
                        "billingPeriod", billingPeriod,
                        "milestoneKey", milestoneKey));
        return ResponseEntity.created(URI.create("/api/v1/obligations/" + id)).body(Map.of(
                "id", id,
                "normalizedInvoiceRef", normalized,
                "billingPeriod", billingPeriod,
                "milestoneKey", milestoneKey,
                "status", "OPEN"));
    }
}
