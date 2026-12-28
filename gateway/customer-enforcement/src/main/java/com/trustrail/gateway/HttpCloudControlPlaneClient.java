package com.trustrail.gateway;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;

import javax.net.ssl.SSLContext;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

@Component
public class HttpCloudControlPlaneClient implements CloudControlPlaneClient {

    private static final Duration TIMEOUT = Duration.ofSeconds(5);

    private final URI baseUri;
    private final String tenantId;
    private final String bearerToken;
    private final ObjectMapper objectMapper;
    private final MtlsSslContextFactory mtlsFactory;
    private volatile HttpClient httpClient;
    private volatile SSLContext activeSslContext;

    @Autowired
    public HttpCloudControlPlaneClient(
            ObjectMapper objectMapper,
            MtlsSslContextFactory mtlsFactory,
            @Value("${trustrail.gateway.cloud-base-url:}") String baseUrl,
            @Value("${trustrail.gateway.expected-tenant-id:}") String tenantId,
            @Value("${trustrail.gateway.cloud-bearer-token:}") String bearerToken,
            @Value("${trustrail.gateway.production-mode:false}") boolean productionMode) {
        this.objectMapper = objectMapper;
        this.mtlsFactory = mtlsFactory;
        this.tenantId = tenantId == null ? "" : tenantId;
        this.bearerToken = bearerToken == null ? "" : bearerToken;
        if (baseUrl == null || baseUrl.isBlank()) {
            this.baseUri = null;
        } else {
            URI parsed = URI.create(baseUrl.trim().replaceAll("/+$", ""));
            String scheme = parsed.getScheme();
            if (!"https".equalsIgnoreCase(scheme) && !"http".equalsIgnoreCase(scheme)) {
                throw new IllegalArgumentException("trustrail.gateway.cloud-base-url must use http or https");
            }
            if (productionMode && !"https".equalsIgnoreCase(scheme)) {
                throw new IllegalStateException("Production gateway requires https:// cloud-base-url");
            }
            this.baseUri = parsed;
        }
        SSLContext ctx = mtlsFactory == null ? null : mtlsFactory.currentContext();
        this.activeSslContext = ctx;
        this.httpClient = buildClient(ctx);
    }

    private HttpClient clientForCurrentCert() {
        if (mtlsFactory != null && mtlsFactory.isEnabled()) {
            SSLContext latest = mtlsFactory.currentContext();
            if (latest != activeSslContext) {
                synchronized (this) {
                    if (latest != activeSslContext) {
                        activeSslContext = latest;
                        httpClient = buildClient(latest);
                    }
                }
            }
        }
        return httpClient;
    }

    private static HttpClient buildClient(SSLContext sslContext) {
        HttpClient.Builder builder = HttpClient.newBuilder()
                .connectTimeout(TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER);
        if (sslContext != null) {
            builder.sslContext(sslContext);
        }
        return builder.build();
    }

    @Override
    public boolean isEnabled() {
        return baseUri != null && !bearerToken.isBlank() && !tenantId.isBlank();
    }

    @Override
    public void consume(String authorizationToken, String transactionHash, String gatewayId, String idempotencyKey) {
        if (!isEnabled()) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,
                    "Cloud consume endpoint is not configured on gateway (failing closed)");
        }
        postJson("/api/v1/executions/consume", idempotencyKey, Map.of(
                "authorizationToken", authorizationToken,
                "transactionHash", transactionHash,
                "integrationId", gatewayId));
    }

    @Override
    public void confirm(String decisionId, String executionReference, String executionStatus, String idempotencyKey) {
        if (!isEnabled()) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,
                    "Cloud confirm endpoint is not configured on gateway (failing closed)");
        }
        postJson("/api/v1/executions/confirm", idempotencyKey, Map.of(
                "decisionId", decisionId,
                "executionReference", executionReference,
                "executionStatus", executionStatus,
                "evidence", Map.of("source", "customer-enforcement-gateway")));
    }

    private void postJson(String path, String idempotencyKey, Map<String, Object> body) {
        try {
            String json = objectMapper.writeValueAsString(body);
            HttpRequest request = HttpRequest.newBuilder(URI.create(baseUri + path))
                    .timeout(TIMEOUT)
                    .header("Content-Type", "application/json")
                    .header("Authorization", "Bearer " + bearerToken)
                    .header("X-Tenant-ID", tenantId)
                    .header("Idempotency-Key", idempotencyKey)
                    .POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8))
                    .build();
            HttpResponse<String> response = clientForCurrentCert().send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() == 409) {
                throw new ResponseStatusException(HttpStatus.CONFLICT,
                        "TrustRail Cloud rejected execution state at " + path);
            }
            if (response.statusCode() == 401 || response.statusCode() == 403) {
                throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                        "TrustRail Cloud denied gateway request at " + path);
            }
            if (response.statusCode() < 200 || response.statusCode() >= 300) {
                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY,
                        "TrustRail Cloud returned HTTP " + response.statusCode() + " at " + path);
            }
        } catch (ResponseStatusException exception) {
            throw exception;
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Interrupted calling TrustRail Cloud");
        } catch (Exception exception) {
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY,
                    "Failed calling TrustRail Cloud at " + path + ": " + exception.getMessage());
        }
    }
}
