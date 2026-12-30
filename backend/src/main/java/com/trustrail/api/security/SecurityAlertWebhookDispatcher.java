package com.trustrail.api.security;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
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
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.lang.Nullable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Per-tenant, HTTPS-only, SSRF-validated outbound webhook dispatcher for queued
 * {@code security_alerts}.
 *
 * <ul>
 *   <li>Requires non-blank HMAC-SHA256 signing secrets (&ge; 16 chars) — never sends unsigned alerts.</li>
 *   <li>Stores tenant webhook HMAC secrets encrypted at rest with AES-256-GCM bound to {@code tenantId} AAD.</li>
 *   <li>Retries failed deliveries with bounded exponential backoff while keeping {@code status='QUEUED'},
 *       and moves exhausted alerts to {@code DEAD_LETTER} with a {@code CRITICAL} log alert.</li>
 * </ul>
 */
@Service
public class SecurityAlertWebhookDispatcher {

    public static final int MIN_HMAC_SECRET_LENGTH = 16;
    private static final Logger LOGGER = LoggerFactory.getLogger(SecurityAlertWebhookDispatcher.class);
    private static final Duration TIMEOUT = Duration.ofSeconds(5);
    private static final long BASE_BACKOFF_SECONDS = 30L;
    private static final long MAX_BACKOFF_SECONDS = 3600L;

    private record WebhookTarget(URI uri, String secret) { }
    record DeliveryAttemptResult(boolean delivered, String error) { }

    private final JdbcTemplate jdbcTemplate;
    private final TenantContext tenantContext;
    private final EndpointSecurityValidator endpointValidator;
    private final WebhookSecretCipher secretCipher;
    private final WebhookTarget defaultTarget;
    private final HttpClient httpClient;

    public SecurityAlertWebhookDispatcher(
            JdbcTemplate jdbcTemplate,
            TenantContext tenantContext,
            String webhookUrl,
            String webhookSecret) {
        this(jdbcTemplate, tenantContext, webhookUrl, webhookSecret,
                new EndpointSecurityValidator(false, ""), new WebhookSecretCipher(""), null);
    }

    @Autowired
    public SecurityAlertWebhookDispatcher(
            JdbcTemplate jdbcTemplate,
            TenantContext tenantContext,
            @Value("${trustrail.alerts.webhook-url:}") String webhookUrl,
            @Value("${trustrail.alerts.webhook-secret:}") String webhookSecret,
            EndpointSecurityValidator endpointValidator,
            WebhookSecretCipher secretCipher) {
        this(jdbcTemplate, tenantContext, webhookUrl, webhookSecret, endpointValidator, secretCipher, null);
    }

    SecurityAlertWebhookDispatcher(
            JdbcTemplate jdbcTemplate,
            TenantContext tenantContext,
            String webhookUrl,
            String webhookSecret,
            EndpointSecurityValidator endpointValidator,
            WebhookSecretCipher secretCipher,
            @Nullable SSLContext sslContext) {
        this.jdbcTemplate = jdbcTemplate;
        this.tenantContext = tenantContext;
        this.endpointValidator = endpointValidator == null
                ? new EndpointSecurityValidator(false, "")
                : endpointValidator;
        this.secretCipher = secretCipher;
        if (webhookUrl == null || webhookUrl.isBlank()) {
            this.defaultTarget = null;
        } else {
            URI uri = this.endpointValidator.validateAndNormalize(webhookUrl);
            if (webhookSecret == null || webhookSecret.isBlank()
                    || webhookSecret.trim().length() < MIN_HMAC_SECRET_LENGTH) {
                throw new IllegalArgumentException(
                        "trustrail.alerts.webhook-secret must be non-blank and at least "
                                + MIN_HMAC_SECRET_LENGTH + " characters when webhook-url is configured");
            }
            this.defaultTarget = new WebhookTarget(uri, webhookSecret.trim());
        }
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
        if (hmacSecret == null || hmacSecret.isBlank() || hmacSecret.trim().length() < MIN_HMAC_SECRET_LENGTH) {
            throw new ResponseStatusException(
                    HttpStatus.UNPROCESSABLE_ENTITY,
                    "hmacSecret is required and must be at least " + MIN_HMAC_SECRET_LENGTH + " characters");
        }
        if (secretCipher == null || !secretCipher.isConfigured()) {
            throw new ResponseStatusException(
                    HttpStatus.SERVICE_UNAVAILABLE,
                    "Webhook secret encryption key is not configured (failing closed)");
        }
        URI validated = endpointValidator.validateAndNormalize(webhookUrl);
        String ciphertext = secretCipher.encrypt(actor.tenantId(), hmacSecret.trim());
        jdbcTemplate.update("""
                INSERT INTO tenant_alert_webhooks (
                    tenant_id, webhook_url, hmac_secret_ciphertext, enabled, updated_by, updated_at
                ) VALUES (?, ?, ?, ?, ?, now())
                ON CONFLICT (tenant_id) DO UPDATE SET
                    webhook_url = EXCLUDED.webhook_url,
                    hmac_secret_ciphertext = EXCLUDED.hmac_secret_ciphertext,
                    enabled = EXCLUDED.enabled,
                    updated_by = EXCLUDED.updated_by,
                    updated_at = now()
                """, actor.tenantId(), validated.toString(), ciphertext, enabled, actor.userId());
        return Map.of(
                "tenantId", actor.tenantId(),
                "webhookUrl", validated.toString(),
                "enabled", enabled,
                "secretEncrypted", true);
    }

    @Transactional
    public Map<String, Object> dispatchQueued(TenantActor actor, int limit) {
        actor.requireAnyRole("ADMIN");
        return dispatchQueuedForTenant(actor.tenantId(), limit);
    }

    @Transactional
    public Map<String, Object> dispatchQueuedForTenant(UUID tenantId, int limit) {
        return dispatchQueuedForTenant(tenantId, limit, Instant.now());
    }

    @Transactional
    public Map<String, Object> dispatchQueuedForTenant(UUID tenantId, int limit, Instant now) {
        tenantContext.setTenant(tenantId);
        WebhookTarget target;
        try {
            target = resolveTargetForTenant(tenantId);
        } catch (Exception exception) {
            LOGGER.error("CRITICAL: unable to resolve alert webhook target for tenant {}: {}",
                    tenantId, exception.getMessage());
            return Map.of("enabled", false, "attempted", 0, "sent", 0, "retrying", 0, "deadLettered", 0, "failed", 0);
        }
        if (target == null) {
            return Map.of("enabled", false, "attempted", 0, "sent", 0, "retrying", 0, "deadLettered", 0, "failed", 0);
        }

        int boundedLimit = Math.min(Math.max(limit, 1), 100);
        List<Map<String, Object>> queued = jdbcTemplate.queryForList("""
                SELECT id, incident_id AS "incidentId", payload::text AS payload,
                       attempts, max_attempts AS "maxAttempts"
                FROM security_alerts
                WHERE tenant_id = ? AND status = 'QUEUED' AND channel = 'WEBHOOK'
                  AND next_attempt_at <= ?
                ORDER BY next_attempt_at ASC, created_at ASC
                LIMIT ?
                FOR UPDATE SKIP LOCKED
                """, tenantId, Timestamp.from(now), boundedLimit);

        int sent = 0;
        int retrying = 0;
        int deadLettered = 0;
        for (Map<String, Object> row : queued) {
            UUID alertId = (UUID) row.get("id");
            String body = String.valueOf(row.get("payload"));
            int attempts = ((Number) row.get("attempts")).intValue() + 1;
            int maxAttempts = Math.max(((Number) row.get("maxAttempts")).intValue(), 1);
            DeliveryAttemptResult result = deliverDetailed(target, alertId, tenantId, body);
            if (result.delivered()) {
                jdbcTemplate.update("""
                        UPDATE security_alerts
                        SET status = 'SENT', attempts = ?, sent_at = ?, last_error = NULL
                        WHERE tenant_id = ? AND id = ?
                        """, attempts, Timestamp.from(now), tenantId, alertId);
                sent++;
            } else if (attempts >= maxAttempts) {
                jdbcTemplate.update("""
                        UPDATE security_alerts
                        SET status = 'DEAD_LETTER', attempts = ?, dead_lettered_at = ?, last_error = ?
                        WHERE tenant_id = ? AND id = ?
                        """, attempts, Timestamp.from(now), truncate(result.error()), tenantId, alertId);
                LOGGER.error("CRITICAL: security alert {} for tenant {} moved to DEAD_LETTER after {} attempts: {}",
                        alertId, tenantId, attempts, result.error());
                deadLettered++;
            } else {
                Instant nextAttempt = now.plusSeconds(backoffSeconds(attempts));
                jdbcTemplate.update("""
                        UPDATE security_alerts
                        SET status = 'QUEUED', attempts = ?, next_attempt_at = ?, last_error = ?
                        WHERE tenant_id = ? AND id = ?
                        """, attempts, Timestamp.from(nextAttempt), truncate(result.error()), tenantId, alertId);
                retrying++;
            }
        }
        return Map.of(
                "enabled", true,
                "attempted", queued.size(),
                "sent", sent,
                "retrying", retrying,
                "deadLettered", deadLettered,
                "failed", retrying + deadLettered);
    }

    @Transactional
    public Map<String, Object> requeueAlert(TenantActor actor, UUID alertId) {
        actor.requireAnyRole("ADMIN");
        tenantContext.setTenant(actor.tenantId());
        int updated = jdbcTemplate.update("""
                UPDATE security_alerts
                SET status = 'QUEUED', attempts = 0, next_attempt_at = now(),
                    dead_lettered_at = NULL, last_error = NULL
                WHERE tenant_id = ? AND id = ? AND status IN ('DEAD_LETTER', 'FAILED')
                """, actor.tenantId(), alertId);
        if (updated == 0) {
            throw new ResponseStatusException(
                    HttpStatus.NOT_FOUND, "No DEAD_LETTER or FAILED alert found for alertId");
        }
        return Map.of("alertId", alertId, "status", "QUEUED");
    }

    public static long backoffSeconds(int attempts) {
        int shift = Math.min(Math.max(attempts - 1, 0), 10);
        return Math.min(BASE_BACKOFF_SECONDS * (1L << shift), MAX_BACKOFF_SECONDS);
    }

    private WebhookTarget resolveTargetForTenant(UUID tenantId) {
        if (jdbcTemplate != null) {
            List<Map<String, Object>> rows = jdbcTemplate.queryForList("""
                    SELECT webhook_url, hmac_secret_ciphertext, enabled
                    FROM tenant_alert_webhooks
                    WHERE tenant_id = ?
                    """, tenantId);
            if (!rows.isEmpty()) {
                Map<String, Object> row = rows.getFirst();
                if (!Boolean.TRUE.equals(row.get("enabled"))) {
                    return null;
                }
                URI uri = endpointValidator.validateAndNormalize(String.valueOf(row.get("webhook_url")));
                String ciphertext = row.get("hmac_secret_ciphertext") == null
                        ? "" : String.valueOf(row.get("hmac_secret_ciphertext"));
                if (ciphertext.isBlank() || secretCipher == null || !secretCipher.isConfigured()) {
                    throw new IllegalStateException("Encrypted webhook HMAC secret cannot be decrypted (failing closed)");
                }
                String decrypted = secretCipher.decrypt(tenantId, ciphertext);
                if (decrypted.isBlank() || decrypted.length() < MIN_HMAC_SECRET_LENGTH) {
                    throw new IllegalStateException("Decrypted webhook HMAC secret is blank or too short (failing closed)");
                }
                return new WebhookTarget(uri, decrypted);
            }
        }
        return defaultTarget;
    }

    boolean deliver(UUID alertId, UUID tenantId, String jsonPayload) {
        if (defaultTarget == null) {
            return false;
        }
        return deliverDetailed(defaultTarget, alertId, tenantId, jsonPayload).delivered();
    }

    private DeliveryAttemptResult deliverDetailed(
            WebhookTarget target, UUID alertId, UUID tenantId, String jsonPayload) {
        if (target.secret() == null || target.secret().isBlank()) {
            return new DeliveryAttemptResult(false, "Missing HMAC secret; refusing to send unsigned alert");
        }
        try {
            HttpRequest request = HttpRequest.newBuilder(target.uri())
                    .timeout(TIMEOUT)
                    .header("Content-Type", "application/json")
                    .header("X-TrustRail-Alert-ID", alertId.toString())
                    .header("X-TrustRail-Tenant-ID", tenantId.toString())
                    .header("X-TrustRail-Signature", "sha256=" + hmacSha256Hex(target.secret(), jsonPayload))
                    .POST(HttpRequest.BodyPublishers.ofString(jsonPayload, StandardCharsets.UTF_8))
                    .build();
            HttpResponse<Void> response = httpClient.send(request, HttpResponse.BodyHandlers.discarding());
            if (response.statusCode() >= 200 && response.statusCode() < 300) {
                return new DeliveryAttemptResult(true, null);
            }
            return new DeliveryAttemptResult(false, "HTTP " + response.statusCode());
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            LOGGER.warn("Webhook delivery interrupted for alert {}", alertId);
            return new DeliveryAttemptResult(false, "Interrupted");
        } catch (Exception exception) {
            LOGGER.warn("Webhook delivery failed for alert {}: {}", alertId, exception.getMessage());
            return new DeliveryAttemptResult(false, exception.getMessage());
        }
    }

    private static String truncate(String value) {
        if (value == null) {
            return "Unknown delivery failure";
        }
        return value.length() > 500 ? value.substring(0, 500) : value;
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
