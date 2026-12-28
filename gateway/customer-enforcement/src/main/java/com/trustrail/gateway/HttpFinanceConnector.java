package com.trustrail.gateway;

import java.math.BigDecimal;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

import javax.net.ssl.SSLContext;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.lang.Nullable;
import org.springframework.stereotype.Component;

/**
 * Reference non-simulated HTTPS/mTLS implementation of {@link FinanceConnector}
 * for customer-owned ERP / bank payment APIs.
 *
 * <p>Activated only when {@code trustrail.gateway.finance-connector.mode=http}.
 * Enforces:
 * <ul>
 *   <li>HTTPS-only destination with no userInfo, no fragment, and {@code Redirect.NEVER}</li>
 *   <li>Mandatory local verification of the customer-owned Ed25519 co-signature
 *       before issuing any outbound network call</li>
 *   <li>{@code Idempotency-Key} forwarding for safe downstream deduplication</li>
 *   <li>Fail-safe outcome mapping: ambiguous errors (5xx, 409, redirects,
 *       timeouts, malformed bodies) return {@code UNKNOWN} — never {@code FAILED}
 *       — so callers must reconcile via {@link #queryStatus(String)} before retrying</li>
 * </ul>
 */
@Component
@ConditionalOnProperty(name = "trustrail.gateway.finance-connector.mode", havingValue = "http")
public class HttpFinanceConnector implements FinanceConnector {

    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    private final URI baseUri;
    private final String bearerToken;
    private final String trustedGatewayPublicKeyX509Base64;
    private final ObjectMapper objectMapper;
    private final MtlsSslContextFactory mtlsFactory;
    private volatile HttpClient httpClient;
    private volatile SSLContext activeSslContext;

    @Autowired
    public HttpFinanceConnector(
            ObjectMapper objectMapper,
            @Nullable GatewaySigningProvider gatewaySigner,
            @Nullable MtlsSslContextFactory mtlsFactory,
            @Value("${trustrail.gateway.finance-connector.http.base-url:}") String baseUrl,
            @Value("${trustrail.gateway.finance-connector.http.bearer-token:}") String bearerToken,
            @Value("${trustrail.gateway.finance-connector.http.trusted-public-key-x509-base64:}") String configuredPubKey) {
        this(objectMapper,
                (configuredPubKey != null && !configuredPubKey.isBlank())
                        ? configuredPubKey.trim()
                        : (gatewaySigner == null ? "" : gatewaySigner.publicKeyX509Base64()),
                mtlsFactory,
                baseUrl,
                bearerToken);
    }

    HttpFinanceConnector(
            ObjectMapper objectMapper,
            String trustedGatewayPublicKeyX509Base64,
            @Nullable MtlsSslContextFactory mtlsFactory,
            String baseUrl,
            String bearerToken) {
        this.objectMapper = objectMapper;
        this.trustedGatewayPublicKeyX509Base64 = trustedGatewayPublicKeyX509Base64 == null
                ? "" : trustedGatewayPublicKeyX509Base64.trim();
        this.mtlsFactory = mtlsFactory;
        this.bearerToken = bearerToken == null ? "" : bearerToken;
        this.baseUri = validateHttpsBaseUri(baseUrl, "trustrail.gateway.finance-connector.http.base-url");
        if (this.trustedGatewayPublicKeyX509Base64.isBlank()) {
            throw new IllegalStateException(
                    "HttpFinanceConnector requires a trusted customer Ed25519 public key (failing closed)");
        }
        SSLContext ctx = (mtlsFactory != null && mtlsFactory.isEnabled()) ? mtlsFactory.currentContext() : null;
        this.activeSslContext = ctx;
        this.httpClient = buildClient(ctx);
    }

    @Override
    public boolean isSimulated() {
        return false;
    }

    @Override
    public GatewayModels.ExecutionOutcome execute(
            String jti,
            String idempotencyReference,
            BigDecimal amount,
            String currency,
            String beneficiaryFingerprint,
            String coSignInput,
            String localCoSignature) {
        // Verify customer co-signature BEFORE opening any outbound connection.
        if (coSignInput == null || localCoSignature == null || localCoSignature.isBlank()
                || !GatewaySigner.verifyEd25519(
                        trustedGatewayPublicKeyX509Base64,
                        coSignInput.getBytes(StandardCharsets.UTF_8),
                        localCoSignature)) {
            throw new SecurityException(
                    "HttpFinanceConnector rejected payment: invalid or missing customer Ed25519 co-signature");
        }

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("jti", jti);
        body.put("idempotencyReference", idempotencyReference);
        body.put("amount", amount.toPlainString());
        body.put("currency", currency);
        body.put("beneficiaryFingerprint", beneficiaryFingerprint);

        try {
            String json = objectMapper.writeValueAsString(body);
            HttpRequest.Builder req = HttpRequest.newBuilder(URI.create(baseUri + "/payments"))
                    .timeout(TIMEOUT)
                    .header("Content-Type", "application/json")
                    .header("Idempotency-Key", idempotencyReference)
                    .header("X-TrustRail-Co-Signature", localCoSignature)
                    .header("X-TrustRail-Co-Sign-Input", coSignInput)
                    .POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8));
            if (!bearerToken.isBlank()) {
                req.header("Authorization", "Bearer " + bearerToken);
            }
            HttpResponse<String> response = clientForCurrentCert()
                    .send(req.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            int code = response.statusCode();
            if (code >= 200 && code < 300) {
                return parseSuccessOutcome(response.body(), idempotencyReference);
            }
            if (code == 400 || code == 401 || code == 403 || code == 422) {
                return new GatewayModels.ExecutionOutcome(
                        "FAILED", idempotencyReference, "Downstream rejected payment with HTTP " + code);
            }
            // 3xx redirects, 409 conflicts, 5xx errors are ambiguous -> force reconciliation.
            return new GatewayModels.ExecutionOutcome(
                    "UNKNOWN", idempotencyReference, "Ambiguous downstream HTTP " + code + "; reconcile before retry");
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            return new GatewayModels.ExecutionOutcome(
                    "UNKNOWN", idempotencyReference, "Interrupted awaiting downstream response");
        } catch (Exception exception) {
            return new GatewayModels.ExecutionOutcome(
                    "UNKNOWN", idempotencyReference, "Downstream transport error: " + exception.getMessage());
        }
    }

    @Override
    public String queryStatus(String executionReference) {
        if (executionReference == null || executionReference.isBlank()) {
            return "UNKNOWN";
        }
        try {
            String encoded = URLEncoder.encode(executionReference, StandardCharsets.UTF_8);
            HttpRequest.Builder req = HttpRequest.newBuilder(URI.create(baseUri + "/payments/" + encoded))
                    .timeout(TIMEOUT)
                    .GET();
            if (!bearerToken.isBlank()) {
                req.header("Authorization", "Bearer " + bearerToken);
            }
            HttpResponse<String> response = clientForCurrentCert()
                    .send(req.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (response.statusCode() < 200 || response.statusCode() >= 300) {
                return "UNKNOWN";
            }
            JsonNode node = objectMapper.readTree(response.body());
            String status = node.path("status").asText("").trim().toUpperCase(Locale.ROOT);
            if ("SUCCEEDED".equals(status) || "FAILED".equals(status)) {
                return status;
            }
            return "UNKNOWN";
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            return "UNKNOWN";
        } catch (Exception exception) {
            return "UNKNOWN";
        }
    }

    private GatewayModels.ExecutionOutcome parseSuccessOutcome(String responseBody, String defaultRef) {
        try {
            JsonNode node = objectMapper.readTree(responseBody);
            String status = node.path("status").asText("").trim().toUpperCase(Locale.ROOT);
            String ref = node.path("executionReference").asText(defaultRef);
            if (ref == null || ref.isBlank()) {
                ref = defaultRef;
            }
            String detail = node.path("detail").asText("Downstream response");
            if ("SUCCEEDED".equals(status) || "FAILED".equals(status) || "UNKNOWN".equals(status)) {
                return new GatewayModels.ExecutionOutcome(status, ref, detail);
            }
            return new GatewayModels.ExecutionOutcome(
                    "UNKNOWN", ref, "Unexpected downstream status value; reconcile before retry");
        } catch (Exception exception) {
            return new GatewayModels.ExecutionOutcome(
                    "UNKNOWN", defaultRef, "Malformed downstream JSON response; reconcile before retry");
        }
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

    private static HttpClient buildClient(@Nullable SSLContext sslContext) {
        HttpClient.Builder builder = HttpClient.newBuilder()
                .connectTimeout(TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER);
        if (sslContext != null) {
            builder.sslContext(sslContext);
        }
        return builder.build();
    }

    static URI validateHttpsBaseUri(String rawUrl, String propertyName) {
        if (rawUrl == null || rawUrl.isBlank()) {
            throw new IllegalArgumentException(propertyName + " is required");
        }
        URI uri = URI.create(rawUrl.trim().replaceAll("/+$", ""));
        if (uri.getScheme() == null || !"https".equalsIgnoreCase(uri.getScheme())) {
            throw new IllegalArgumentException(propertyName + " must use https://");
        }
        if (uri.getHost() == null || uri.getHost().isBlank()) {
            throw new IllegalArgumentException(propertyName + " must include a valid host");
        }
        if (uri.getRawUserInfo() != null) {
            throw new IllegalArgumentException(propertyName + " must not contain userInfo credentials");
        }
        if (uri.getRawFragment() != null) {
            throw new IllegalArgumentException(propertyName + " must not contain a fragment");
        }
        return uri;
    }
}
