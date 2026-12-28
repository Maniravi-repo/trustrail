package com.trustrail.gateway;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * External HTTPS webhook alerter for DEAD_LETTER confirmation outbox records.
 * Signs payloads with HMAC-SHA256 (X-TrustRail-Timestamp + X-TrustRail-Signature),
 * disables HTTP redirects, applies cooldown deduplication (while immediately
 * re-alerting whenever the dead-letter count increases), and never exposes
 * payment credentials or bank account numbers.
 */
@Component
public class DeadLetterAlertDispatcher {

    private static final Logger LOGGER = LoggerFactory.getLogger(DeadLetterAlertDispatcher.class);
    private static final Duration TIMEOUT = Duration.ofSeconds(3);
    private static final int SAMPLE_LIMIT = 10;

    private final String gatewayId;
    private final URI webhookUri;
    private final String webhookSecret;
    private final long cooldownSeconds;
    private final ObjectMapper objectMapper;
    private final HttpClient httpClient;
    private final AtomicReference<AlertState> lastAlert = new AtomicReference<>(new AlertState(0L, Instant.EPOCH));

    @Autowired
    public DeadLetterAlertDispatcher(
            ObjectMapper objectMapper,
            @Value("${trustrail.gateway.id:trustrail-local-integration}") String gatewayId,
            @Value("${trustrail.gateway.outbox.alert-webhook-url:}") String webhookUrl,
            @Value("${trustrail.gateway.outbox.alert-webhook-secret:}") String webhookSecret,
            @Value("${trustrail.gateway.outbox.alert-cooldown-seconds:300}") long cooldownSeconds) {
        this(objectMapper, gatewayId, webhookUrl, webhookSecret, cooldownSeconds, false);
    }

    DeadLetterAlertDispatcher(
            ObjectMapper objectMapper,
            String gatewayId,
            String webhookUrl,
            String webhookSecret,
            long cooldownSeconds,
            boolean allowHttpForTest) {
        this.objectMapper = objectMapper;
        this.gatewayId = gatewayId == null ? "unknown-gateway" : gatewayId.trim();
        this.webhookSecret = webhookSecret == null ? "" : webhookSecret;
        this.cooldownSeconds = Math.max(cooldownSeconds, 0L);
        this.webhookUri = parseWebhookUri(webhookUrl, allowHttpForTest);
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    public boolean isEnabled() {
        return webhookUri != null;
    }

    /**
     * Dispatches a dead-letter alert when {@code deadLetterCount > 0} and either
     * the count increased since the previous alert or the cooldown window elapsed.
     * Returns {@code true} if an HTTP 2xx webhook was delivered.
     */
    public boolean notifyIfNeeded(ConfirmationOutbox outbox, long deadLetterCount, long pendingCount, Instant now) {
        if (deadLetterCount <= 0) {
            lastAlert.set(new AlertState(0L, Instant.EPOCH));
            return false;
        }
        if (webhookUri == null) {
            return false;
        }
        AlertState prev = lastAlert.get();
        boolean countIncreased = deadLetterCount > prev.count();
        boolean cooldownElapsed = !now.isBefore(prev.sentAt().plusSeconds(cooldownSeconds));
        if (!countIncreased && !cooldownElapsed) {
            return false;
        }

        List<Map<String, Object>> samples = outbox.listDeadLetter(SAMPLE_LIMIT).stream()
                .map(rec -> {
                    Map<String, Object> item = new LinkedHashMap<>();
                    item.put("jti", rec.jti());
                    item.put("decisionId", rec.decisionId());
                    item.put("executionReference", rec.executionReference());
                    item.put("executionStatus", rec.executionStatus());
                    item.put("attempts", rec.attempts());
                    item.put("maxAttempts", rec.maxAttempts());
                    item.put("lastError", truncate(rec.lastError(), 240));
                    return item;
                })
                .toList();

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("event", "OUTBOX_DEAD_LETTER");
        payload.put("severity", "CRITICAL");
        payload.put("gatewayId", gatewayId);
        payload.put("deadLetterCount", deadLetterCount);
        payload.put("pendingCount", pendingCount);
        payload.put("timestamp", now.toString());
        payload.put("samples", samples);

        try {
            String body = objectMapper.writeValueAsString(payload);
            String timestamp = String.valueOf(now.getEpochSecond());
            HttpRequest.Builder req = HttpRequest.newBuilder(webhookUri)
                    .timeout(TIMEOUT)
                    .header("Content-Type", "application/json")
                    .header("X-TrustRail-Event", "OUTBOX_DEAD_LETTER")
                    .header("X-TrustRail-Timestamp", timestamp);
            if (!webhookSecret.isBlank()) {
                req.header("X-TrustRail-Signature", "sha256=" + hmacSha256Hex(webhookSecret, timestamp + "." + body));
            }
            HttpResponse<Void> response = httpClient.send(
                    req.POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8)).build(),
                    HttpResponse.BodyHandlers.discarding());
            if (response.statusCode() >= 200 && response.statusCode() < 300) {
                lastAlert.set(new AlertState(deadLetterCount, now));
                return true;
            }
            LOGGER.error("Dead-letter alert webhook returned HTTP {} for gateway={}", response.statusCode(), gatewayId);
            return false;
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            LOGGER.error("Dead-letter alert webhook interrupted for gateway={}", gatewayId);
            return false;
        } catch (Exception exception) {
            LOGGER.error("Dead-letter alert webhook failed for gateway={}: {}", gatewayId, exception.getMessage());
            return false;
        }
    }

    private static URI parseWebhookUri(String rawUrl, boolean allowHttpForTest) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return null;
        }
        URI uri = URI.create(rawUrl.trim());
        String scheme = uri.getScheme();
        boolean validScheme = "https".equalsIgnoreCase(scheme)
                || (allowHttpForTest && "http".equalsIgnoreCase(scheme));
        if (!validScheme || uri.getHost() == null || uri.getHost().isBlank()) {
            throw new IllegalArgumentException("Dead-letter alert webhook URL must use https://");
        }
        if (uri.getRawUserInfo() != null) {
            throw new IllegalArgumentException("Dead-letter alert webhook URL must not contain userInfo");
        }
        return uri;
    }

    static String hmacSha256Hex(String secret, String message) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        return HexFormat.of().formatHex(mac.doFinal(message.getBytes(StandardCharsets.UTF_8)));
    }

    private static String truncate(String value, int max) {
        if (value == null) {
            return "";
        }
        return value.length() > max ? value.substring(0, max) : value;
    }

    private record AlertState(long count, Instant sentAt) { }
}
