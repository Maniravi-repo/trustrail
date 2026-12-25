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

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Tenant-scoped, disabled-by-default outbound webhook dispatcher for queued
 * {@code security_alerts}. Strictly respects PostgreSQL RLS via {@link TenantContext}.
 */
@Service
public class SecurityAlertWebhookDispatcher {

    private static final Logger LOGGER = LoggerFactory.getLogger(SecurityAlertWebhookDispatcher.class);
    private static final Duration TIMEOUT = Duration.ofSeconds(5);

    private final JdbcTemplate jdbcTemplate;
    private final TenantContext tenantContext;
    private final URI webhookUri;
    private final String webhookSecret;
    private final HttpClient httpClient;

    public SecurityAlertWebhookDispatcher(
            JdbcTemplate jdbcTemplate,
            TenantContext tenantContext,
            @Value("${trustrail.alerts.webhook-url:}") String webhookUrl,
            @Value("${trustrail.alerts.webhook-secret:}") String webhookSecret) {
        this.jdbcTemplate = jdbcTemplate;
        this.tenantContext = tenantContext;
        this.webhookUri = parseAndValidateUri(webhookUrl);
        this.webhookSecret = webhookSecret == null ? "" : webhookSecret;
        this.httpClient = HttpClient.newBuilder().connectTimeout(TIMEOUT).build();
    }

    public boolean isEnabled() {
        return webhookUri != null;
    }

    @Transactional
    public Map<String, Object> dispatchQueued(TenantActor actor, int limit) {
        actor.requireAnyRole("ADMIN");
        tenantContext.setTenant(actor.tenantId());
        if (!isEnabled()) {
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
                """, actor.tenantId(), boundedLimit);

        int sent = 0;
        int failed = 0;
        for (Map<String, Object> row : queued) {
            UUID alertId = (UUID) row.get("id");
            String body = String.valueOf(row.get("payload"));
            boolean ok = deliver(alertId, actor.tenantId(), body);
            jdbcTemplate.update("""
                    UPDATE security_alerts SET status = ?
                    WHERE tenant_id = ? AND id = ?
                    """, ok ? "SENT" : "FAILED", actor.tenantId(), alertId);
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

    boolean deliver(UUID alertId, UUID tenantId, String jsonPayload) {
        try {
            HttpRequest.Builder builder = HttpRequest.newBuilder(webhookUri)
                    .timeout(TIMEOUT)
                    .header("Content-Type", "application/json")
                    .header("X-TrustRail-Alert-ID", alertId.toString())
                    .header("X-TrustRail-Tenant-ID", tenantId.toString())
                    .POST(HttpRequest.BodyPublishers.ofString(jsonPayload, StandardCharsets.UTF_8));
            if (!webhookSecret.isBlank()) {
                builder.header("X-TrustRail-Signature", "sha256=" + hmacSha256Hex(webhookSecret, jsonPayload));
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

    private static URI parseAndValidateUri(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return null;
        }
        URI uri = URI.create(rawUrl.trim());
        String scheme = uri.getScheme();
        if (scheme == null || (!"https".equalsIgnoreCase(scheme) && !"http".equalsIgnoreCase(scheme))) {
            throw new IllegalArgumentException("trustrail.alerts.webhook-url must use http or https");
        }
        if (uri.getHost() == null || uri.getHost().isBlank()) {
            throw new IllegalArgumentException("trustrail.alerts.webhook-url must include a host");
        }
        return uri;
    }
}
