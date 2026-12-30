package com.trustrail.gateway;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;

import javax.net.ssl.SSLContext;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

/**
 * Gateway-to-Cloud HTTP client with optional outbound mTLS and automatic
 * OAuth2 {@code client_credentials} token refresh (N-02).
 *
 * <p>When {@code cloud-oauth-token-url}, {@code cloud-oauth-client-id}, and
 * {@code cloud-oauth-client-secret} are configured, access tokens are cached
 * until 30 seconds before expiry, refreshed automatically, and retried once on
 * HTTP 401. Static {@code cloud-bearer-token} is retained strictly for local
 * development/tests and rejected in production mode.
 */
@Component
public class HttpCloudControlPlaneClient implements CloudControlPlaneClient {

    private static final Duration TIMEOUT = Duration.ofSeconds(5);
    private static final long REFRESH_SKEW_SECONDS = 30L;
    private static final long DEFAULT_TOKEN_TTL_SECONDS = 60L;

    private final URI baseUri;
    private final String tenantId;
    private final String staticBearerToken;
    private final URI oauthTokenUri;
    private final String oauthClientId;
    private final String oauthClientSecret;
    private final String oauthScope;
    private final ObjectMapper objectMapper;
    private final MtlsSslContextFactory mtlsFactory;
    private volatile HttpClient httpClient;
    private volatile SSLContext activeSslContext;
    private volatile CachedToken cachedToken;

    public HttpCloudControlPlaneClient(
            ObjectMapper objectMapper,
            MtlsSslContextFactory mtlsFactory,
            String baseUrl,
            String tenantId,
            String bearerToken,
            boolean productionMode) {
        this(objectMapper, mtlsFactory, baseUrl, tenantId, bearerToken, "", "", "", "", productionMode);
    }

    @Autowired
    public HttpCloudControlPlaneClient(
            ObjectMapper objectMapper,
            MtlsSslContextFactory mtlsFactory,
            @Value("${trustrail.gateway.cloud-base-url:}") String baseUrl,
            @Value("${trustrail.gateway.expected-tenant-id:}") String tenantId,
            @Value("${trustrail.gateway.cloud-bearer-token:}") String bearerToken,
            @Value("${trustrail.gateway.cloud-oauth-token-url:}") String oauthTokenUrl,
            @Value("${trustrail.gateway.cloud-oauth-client-id:}") String oauthClientId,
            @Value("${trustrail.gateway.cloud-oauth-client-secret:}") String oauthClientSecret,
            @Value("${trustrail.gateway.cloud-oauth-scope:}") String oauthScope,
            @Value("${trustrail.gateway.production-mode:false}") boolean productionMode) {
        this.objectMapper = objectMapper;
        this.mtlsFactory = mtlsFactory;
        this.tenantId = tenantId == null ? "" : tenantId;
        this.staticBearerToken = bearerToken == null ? "" : bearerToken;
        this.oauthClientId = oauthClientId == null ? "" : oauthClientId.trim();
        this.oauthClientSecret = oauthClientSecret == null ? "" : oauthClientSecret;
        this.oauthScope = oauthScope == null ? "" : oauthScope.trim();
        this.baseUri = parseEndpoint(baseUrl, "trustrail.gateway.cloud-base-url", productionMode);
        this.oauthTokenUri = parseEndpoint(oauthTokenUrl, "trustrail.gateway.cloud-oauth-token-url", productionMode);
        SSLContext ctx = mtlsFactory == null ? null : mtlsFactory.currentContext();
        this.activeSslContext = ctx;
        this.httpClient = buildClient(ctx);
    }

    private static URI parseEndpoint(String rawUrl, String label, boolean productionMode) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return null;
        }
        URI parsed = URI.create(rawUrl.trim().replaceAll("/+$", ""));
        String scheme = parsed.getScheme();
        if (!"https".equalsIgnoreCase(scheme) && !"http".equalsIgnoreCase(scheme)) {
            throw new IllegalArgumentException(label + " must use http or https");
        }
        if (productionMode && !"https".equalsIgnoreCase(scheme)) {
            throw new IllegalStateException("Production gateway requires https:// " + label);
        }
        return parsed;
    }

    private boolean isOAuthConfigured() {
        return oauthTokenUri != null && !oauthClientId.isBlank() && !oauthClientSecret.isBlank();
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
        return baseUri != null && !tenantId.isBlank()
                && (isOAuthConfigured() || !staticBearerToken.isBlank());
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

    private String resolveAccessToken(boolean forceRefresh) {
        if (!isOAuthConfigured()) {
            return staticBearerToken;
        }
        Instant now = Instant.now();
        CachedToken current = cachedToken;
        if (!forceRefresh && current != null && current.refreshAfter().isAfter(now)) {
            return current.accessToken();
        }
        synchronized (this) {
            now = Instant.now();
            current = cachedToken;
            if (!forceRefresh && current != null && current.refreshAfter().isAfter(now)) {
                return current.accessToken();
            }
            CachedToken fetched = fetchOAuthToken(now);
            cachedToken = fetched;
            return fetched.accessToken();
        }
    }

    private CachedToken fetchOAuthToken(Instant now) {
        try {
            StringBuilder form = new StringBuilder("grant_type=client_credentials");
            form.append("&client_id=").append(URLEncoder.encode(oauthClientId, StandardCharsets.UTF_8));
            form.append("&client_secret=").append(URLEncoder.encode(oauthClientSecret, StandardCharsets.UTF_8));
            if (!oauthScope.isBlank()) {
                form.append("&scope=").append(URLEncoder.encode(oauthScope, StandardCharsets.UTF_8));
            }
            HttpRequest request = HttpRequest.newBuilder(oauthTokenUri)
                    .timeout(TIMEOUT)
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .POST(HttpRequest.BodyPublishers.ofString(form.toString(), StandardCharsets.UTF_8))
                    .build();
            HttpResponse<String> response = clientForCurrentCert()
                    .send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (response.statusCode() < 200 || response.statusCode() >= 300) {
                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY,
                        "OAuth2 token endpoint returned HTTP " + response.statusCode());
            }
            JsonNode json = objectMapper.readTree(response.body());
            String accessToken = json.path("access_token").asText("");
            if (accessToken.isBlank()) {
                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY,
                        "OAuth2 token response missing access_token");
            }
            long expiresIn = json.path("expires_in").asLong(DEFAULT_TOKEN_TTL_SECONDS);
            if (expiresIn <= 0) {
                expiresIn = DEFAULT_TOKEN_TTL_SECONDS;
            }
            long skew = Math.min(REFRESH_SKEW_SECONDS, Math.max(expiresIn / 4, 1L));
            Instant refreshAfter = now.plusSeconds(Math.max(expiresIn - skew, 1L));
            return new CachedToken(accessToken, refreshAfter);
        } catch (ResponseStatusException exception) {
            throw exception;
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Interrupted fetching OAuth2 token");
        } catch (Exception exception) {
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY,
                    "Failed fetching OAuth2 token: " + exception.getMessage());
        }
    }

    private void postJson(String path, String idempotencyKey, Map<String, Object> body) {
        try {
            String json = objectMapper.writeValueAsString(body);
            String token = resolveAccessToken(false);
            HttpResponse<String> response = sendAuthenticatedPost(path, idempotencyKey, json, token);
            if (response.statusCode() == 401 && isOAuthConfigured()) {
                token = resolveAccessToken(true);
                response = sendAuthenticatedPost(path, idempotencyKey, json, token);
            }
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

    private HttpResponse<String> sendAuthenticatedPost(
            String path, String idempotencyKey, String json, String token) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUri + path))
                .timeout(TIMEOUT)
                .header("Content-Type", "application/json")
                .header("Authorization", "Bearer " + token)
                .header("X-Tenant-ID", tenantId)
                .header("Idempotency-Key", idempotencyKey)
                .POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8))
                .build();
        return clientForCurrentCert().send(request, HttpResponse.BodyHandlers.ofString());
    }

    private record CachedToken(String accessToken, Instant refreshAfter) { }
}
