package com.trustrail.api.security;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.SSLContext;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.lang.Nullable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Per-tenant, HTTPS-only, SSRF-validated outbound webhook dispatcher for queued
 * {@code security_alerts} (closes F-23). Strictly enforces PostgreSQL RLS via
 * {@link TenantContext} and disables HTTP redirects ({@code Redirect.NEVER}).
 */
@Service
public class SecurityAlertWebhookDispatcher {

    private static final Logger LOGGER = LoggerFactory.getLogger(SecurityAlertWebhookDispatcher.class);
    private static final Duration TIMEOUT = Duration.ofSeconds(5);

    private record WebhookTarget(URI uri, String secret) { }

    private final JdbcTemplate jdbcTemplate;
    private final TenantContext tenantContext;
    private final EndpointSecurityValidator endpointValidator;
    private final WebhookTarget defaultTarget;
    private final HttpClient httpClient;

    public SecurityAlertWebhookDispatcher(
            JdbcTemplate jdbcTemplate,
            TenantContext tenantContext,
            String webhookUrl,
            String webhookSecret) {
        this(jdbcTemplate, tenantContext, webhookUrl, webhookSecret,
                new EndpointSecurityValidator(false, ""), null);
    }

    @Autowired
    public SecurityAlertWebhookDispatcher(
            JdbcTemplate jdbcTemplate,
            TenantContext tenantContext,
            @Value("${trustrail.alerts.webhook-url:}") String webhookUrl,
            @Value("${trustrail.alerts.webhook-secret:}") String webhookSecret,
            EndpointSecurityValidator endpointValidator) {
        this(jdbcTemplate, tenantContext, webhookUrl, webhookSecret, endpointValidator, null);
    }

    SecurityAlertWebhookDispatcher(
            JdbcTemplate jdbcTemplate,
            TenantContext tenantContext,
            String webhookUrl,
            String webhookSecret,
            EndpointSecurityValidator endpointValidator,
            @Nullable SSLContext sslContext) {
        this.jdbcTemplate = jdbcTemplate;
        this.tenantContext = tenantContext;
        this.endpointValidator = endpointValidator == null
                ? new EndpointSecurityValidator(false, "")
                : endpointValidator;
        this.defaultTarget = (webhookUrl == null || webhookUrl.isBlank())
                ? null
                : new WebhookTarget(
                        this.endpointValidator.validateAndNormalize(webhookUrl),
                        webhookSecret == null ? "" : webhookSecret);
        HttpClient.Builder builder = HttpClient.newBuilder()
                .connectTimeout(TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER);
        if (sslContext != null) {
            builder.sslContext(sslContext);
        }
        this.httpClient = builder.build();
    }

    public boolean isEnabled() {
        return defaultTarget != null;
    }

    @Transactional
    public Map<String, Object> configureTenantWebhook(
            TenantActor actor, String webhookUrl, String hmacSecret, boolean enabled) {
        actor.requireAnyRole("ADMIN");
        tenantContext.setTenant(actor.tenantId());
        URI validated = endpointValidator.validateAndNormalize(webhookUrl);
        jdbcTemplate.update("""
                INSERT INTO tenant_alert_webhooks (tenant_id, webhook_url, hmac_secret, enabled, updated_by, updated_at)
                VALUES (?, ?, ?, ?, ?, now())
                ON CONFLICT (tenant_id) DO UPDATE SET
                    webhook_url = EXCLUDED.webhook_url,
                    hmac_secret = EXCLUDED.hmac_secret,
                    enabled = EXCLUDED.enabled,
                    updated_by = EXCLUDED.updated_by,
                    updated_at = now()
                """, actor.tenantId(), validated.toString(), hmacSecret == null ? "" : hmacSecret, enabled, actor.userId());
        return Map.of(
                "tenantId", actor.tenantId(),
                "webhookUrl", validated.toString(),
                "enabled", enabled);
    }

    @Transactional
    public Map<String, Object> dispatchQueued(TenantActor actor, int limit) {
        actor.requireAnyRole("ADMIN");
        return dispatchQueuedForTenant(actor.tenantId(), limit);
    }

    @Transactional
    public Map<String, Object> dispatchQueuedForTenant(UUID tenantId, int limit) {
        tenantContext.setTenant(tenantId);
        WebhookTarget target = resolveTargetForTenant(tenantId);
        if (target == null) {
            return Map.of("enabled", false, "attempted", 0, "sent", 0, "failed", 0);
        }

        int boundedLimit = Math.min(Math.max(limit, 1), 100);
        List<Map<String, Object>> queued = jdbcTemplate.queryForList("""
                SELECT id, incident_id AS "incidentId", payload::text AS payload
                FROM security_alerts
                WHERE tenant_id = ? AND status = 'QUEUED' AND channel = 'WEBHOOK'
                ORDER BY created_at ASC
                LIMIT ?
                FOR UPDATE SKIP LOCKED
                """, tenantId, boundedLimit);

        int sent = 0;
        int failed = 0;
        for (Map<String, Object> row : queued) {
            UUID alertId = (UUID) row.get("id");
            String body = String.valueOf(row.get("payload"));
            boolean ok = deliver(target, alertId, tenantId, body);
            jdbcTemplate.update("""
                    UPDATE security_alerts SET status = ?
                    WHERE tenant_id = ? AND id = ?
                    """, ok ? "SENT" : "FAILED", tenantId, alertId);
            if (ok) {
                sent++;
            } else {
                failed++;
            }
        }
        return Map.of(
                "enabled", true,
                "attempted", queued.size(),
                "sent", sent,
                "failed", failed);
    }

    private WebhookTarget resolveTargetForTenant(UUID tenantId) {
        if (jdbcTemplate != null) {
            List<Map<String, Object>> rows = jdbcTemplate.queryForList("""
                    SELECT webhook_url, hmac_secret, enabled
                    FROM tenant_alert_webhooks
                    WHERE tenant_id = ?
                    """, tenantId);
            if (!rows.isEmpty()) {
                Map<String, Object> row = rows.getFirst();
                if (!Boolean.TRUE.equals(row.get("enabled"))) {
                    return null;
                }
                URI uri = endpointValidator.validateAndNormalize(String.valueOf(row.get("webhook_url")));
                String secret = row.get("hmac_secret") == null ? "" : String.valueOf(row.get("hmac_secret"));
                return new WebhookTarget(uri, secret);
            }
        }
        return defaultTarget;
    }

    boolean deliver(UUID alertId, UUID tenantId, String jsonPayload) {
        if (defaultTarget == null) {
            return false;
        }
        return deliver(defaultTarget, alertId, tenantId, jsonPayload);
    }

    private boolean deliver(WebhookTarget target, UUID alertId, UUID tenantId, String jsonPayload) {
        try {
            HttpRequest.Builder builder = HttpRequest.newBuilder(target.uri())
                    .timeout(TIMEOUT)
                    .header("Content-Type", "application/json")
                    .header("X-TrustRail-Alert-ID", alertId.toString())
                    .header("X-TrustRail-Tenant-ID", tenantId.toString())
                    .POST(HttpRequest.BodyPublishers.ofString(jsonPayload, StandardCharsets.UTF_8));
            if (!target.secret().isBlank()) {
                builder.header("X-TrustRail-Signature", "sha256=" + hmacSha256Hex(target.secret(), jsonPayload));
            }
            HttpResponse<Void> response = httpClient.send(builder.build(), HttpResponse.BodyHandlers.discarding());
            return response.statusCode() >= 200 && response.statusCode() < 300;
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            LOGGER.warn("Webhook delivery interrupted for alert {}", alertId);
            return false;
        } catch (Exception exception) {
            LOGGER.warn("Webhook delivery failed for alert {}: {}", alertId, exception.getMessage());
            return false;
        }
    }

    public static String hmacSha256Hex(String secret, String message) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            byte[] digest = mac.doFinal(message.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (Exception exception) {
            throw new IllegalStateException("Could not compute HMAC-SHA256 signature", exception);
        }
    }
}
