package com.trustrail.api.security;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/security")
public class SecurityIncidentController {

    private final TenantActorResolver actorResolver;
    private final SecurityIncidentService incidentService;
    private final SecurityAlertWebhookDispatcher webhookDispatcher;

    public SecurityIncidentController(
            TenantActorResolver actorResolver,
            SecurityIncidentService incidentService,
            SecurityAlertWebhookDispatcher webhookDispatcher) {
        this.actorResolver = actorResolver;
        this.incidentService = incidentService;
        this.webhookDispatcher = webhookDispatcher;
    }

    public record TenantWebhookConfigRequest(
            @jakarta.validation.constraints.NotBlank String webhookUrl,
            @jakarta.validation.constraints.NotBlank @jakarta.validation.constraints.Size(min = 16, max = 512) String hmacSecret,
            boolean enabled) { }

    @org.springframework.web.bind.annotation.PutMapping("/alerts/webhook")
    public Map<String, Object> configureWebhook(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @jakarta.validation.Valid @RequestBody TenantWebhookConfigRequest request) {
        return webhookDispatcher.configureTenantWebhook(
                actorResolver.requireActor(tenantId),
                request.webhookUrl(),
                request.hmacSecret(),
                request.enabled());
    }

    @PostMapping("/alerts/dispatch")
    public Map<String, Object> dispatchAlerts(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @RequestParam(defaultValue = "25") int limit) {
        return webhookDispatcher.dispatchQueued(actorResolver.requireActor(tenantId), limit);
    }

    @PostMapping("/alerts/{alertId}/requeue")
    public Map<String, Object> requeueAlert(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable UUID alertId) {
        return webhookDispatcher.requeueAlert(actorResolver.requireActor(tenantId), alertId);
    }

    @GetMapping("/incidents")
    public List<Map<String, Object>> incidents(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @RequestParam(defaultValue = "50") int limit) {
        return incidentService.listIncidents(actorResolver.requireActor(tenantId), limit);
    }

    @GetMapping("/alerts")
    public List<Map<String, Object>> alerts(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @RequestParam(defaultValue = "50") int limit) {
        return incidentService.listAlerts(actorResolver.requireActor(tenantId), limit);
    }

    @PostMapping("/incidents/{incidentId}/resolve")
    public Map<String, Object> resolve(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable UUID incidentId,
            @RequestBody(required = false) Map<String, String> body) {
        String note = body == null ? "" : body.getOrDefault("note", "");
        return incidentService.resolveIncident(actorResolver.requireActor(tenantId), incidentId, note);
    }
}
