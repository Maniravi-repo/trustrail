package com.trustrail.api.audit;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantActorResolver;
import com.trustrail.api.security.TenantContext;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/audit")
public class AuditController {

    private final TenantActorResolver actorResolver;
    private final AuditEventRepository auditEventRepository;
    private final AuditCheckpointService checkpointService;
    private final AuditChainVerifier chainVerifier;
    private final TenantContext tenantContext;

    public AuditController(
            TenantActorResolver actorResolver,
            AuditEventRepository auditEventRepository,
            AuditCheckpointService checkpointService,
            AuditChainVerifier chainVerifier,
            TenantContext tenantContext) {
        this.actorResolver = actorResolver;
        this.auditEventRepository = auditEventRepository;
        this.checkpointService = checkpointService;
        this.chainVerifier = chainVerifier;
        this.tenantContext = tenantContext;
    }

    @GetMapping("/events")
    @Transactional(readOnly = true)
    public List<AuditEventResponse> events(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @RequestParam(required = false) String resourceType,
            @RequestParam(required = false) UUID resourceId,
            @RequestParam(required = false) String eventType,
            @RequestParam(defaultValue = "50") int limit) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        actor.requireAnyRole("ADMIN", "FINANCE", "AUDITOR");
        tenantContext.setTenant(actor.tenantId());
        int boundedLimit = Math.min(Math.max(limit, 1), 200);
        return auditEventRepository.search(actor.tenantId(), resourceType, resourceId, eventType, boundedLimit);
    }

    @PostMapping("/checkpoints")
    public Map<String, Object> createCheckpoint(@RequestHeader("X-Tenant-ID") UUID tenantId) {
        return checkpointService.createCheckpoint(actorResolver.requireActor(tenantId));
    }

    @GetMapping("/checkpoints")
    public List<Map<String, Object>> listCheckpoints(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @RequestParam(defaultValue = "20") int limit) {
        return checkpointService.listCheckpoints(actorResolver.requireActor(tenantId), limit);
    }

    @GetMapping("/verify")
    public Map<String, Object> verifyChain(@RequestHeader("X-Tenant-ID") UUID tenantId) {
        return chainVerifier.verify(actorResolver.requireActor(tenantId));
    }
}
