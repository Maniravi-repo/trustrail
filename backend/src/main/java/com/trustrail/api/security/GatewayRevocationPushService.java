package com.trustrail.api.security;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * Best-effort authenticated push of tenant/mandate revocation epoch bumps to
 * active registered customer gateways (F-10), updating last_synced_epoch and
 * last_heartbeat_at on success.
 */
@Service
public class GatewayRevocationPushService {

    private static final Logger LOGGER = LoggerFactory.getLogger(GatewayRevocationPushService.class);
    private static final Duration TIMEOUT = Duration.ofSeconds(3);

    private final JdbcTemplate jdbcTemplate;
    private final ObjectMapper objectMapper;
    private final String gatewayAuthToken;
    private final HttpClient httpClient;

    public GatewayRevocationPushService(
            JdbcTemplate jdbcTemplate,
            ObjectMapper objectMapper,
            @Value("${trustrail.gateway.push-auth-token:}") String gatewayAuthToken) {
        this.jdbcTemplate = jdbcTemplate;
        this.objectMapper = objectMapper;
        this.gatewayAuthToken = gatewayAuthToken == null ? "" : gatewayAuthToken;
        this.httpClient = HttpClient.newBuilder().connectTimeout(TIMEOUT).build();
    }

    public int pushRevocation(UUID tenantId, long tenantEpoch, String mandateId, long mandateEpoch) {
        if (gatewayAuthToken.isBlank()) {
            return 0;
        }
        List<Map<String, Object>> gateways = jdbcTemplate.queryForList("""
                SELECT id, gateway_id, endpoint_url
                FROM gateway_instances
                WHERE tenant_id = ? AND status = 'ACTIVE' AND endpoint_url IS NOT NULL
                """, tenantId);
        int pushed = 0;
        for (Map<String, Object> gw : gateways) {
            UUID rowId = (UUID) gw.get("id");
            String gatewayId = String.valueOf(gw.get("gateway_id"));
            String endpoint = String.valueOf(gw.get("endpoint_url")).trim().replaceAll("/+$", "");
            if (deliver(endpoint, gatewayId, tenantId.toString(), tenantEpoch, mandateId, mandateEpoch)) {
                jdbcTemplate.update("""
                        UPDATE gateway_instances
                        SET last_synced_epoch = GREATEST(last_synced_epoch, ?), last_heartbeat_at = now()
                        WHERE tenant_id = ? AND id = ?
                        """, tenantEpoch, tenantId, rowId);
                pushed++;
            }
        }
        return pushed;
    }

    boolean deliver(String baseUrl, String gatewayId, String tenantId, long tenantEpoch, String mandateId, long mandateEpoch) {
        try {
            URI uri = URI.create(baseUrl + "/gateway/v1/revocations");
            if (!"https".equalsIgnoreCase(uri.getScheme()) && !"http".equalsIgnoreCase(uri.getScheme())) {
                return false;
            }
            String json = objectMapper.writeValueAsString(Map.of(
                    "gatewayId", gatewayId,
                    "tenantId", tenantId,
                    "mandateId", mandateId == null ? "" : mandateId,
                    "tenantEpoch", tenantEpoch,
                    "mandateEpoch", mandateEpoch));
            HttpRequest request = HttpRequest.newBuilder(uri)
                    .timeout(TIMEOUT)
                    .header("Content-Type", "application/json")
                    .header("X-Revocation-Auth", gatewayAuthToken)
                    .POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8))
                    .build();
            HttpResponse<Void> response = httpClient.send(request, HttpResponse.BodyHandlers.discarding());
            return response.statusCode() >= 200 && response.statusCode() < 300;
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            LOGGER.warn("Gateway revocation push interrupted for {}", baseUrl);
            return false;
        } catch (Exception exception) {
            LOGGER.warn("Gateway revocation push failed for {}: {}", baseUrl, exception.getMessage());
            return false;
        }
    }
}
