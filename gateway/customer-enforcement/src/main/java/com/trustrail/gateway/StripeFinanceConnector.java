package com.trustrail.gateway;

import java.math.BigDecimal;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Locale;

import javax.net.ssl.SSLContext;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.lang.Nullable;
import org.springframework.stereotype.Component;

/**
 * Stripe Payouts v1 ({@code /v1/payouts}) implementation of {@link FinanceConnector}
 * using pure JDK {@link HttpClient} (no extra SDK dependency surface).
 *
 * <p>Activated via {@code trustrail.gateway.finance-connector.mode=stripe}.
 * Enforces:
 * <ul>
 *   <li>HTTPS-only base URL, no userInfo/fragment, and {@code Redirect.NEVER}</li>
 *   <li>Mandatory local Ed25519 co-signature verification before any network call</li>
 *   <li>{@code allow-live-keys=false} safety default rejecting {@code sk_live_*} keys
 *       until explicitly enabled for production cutover</li>
 *   <li>Exact minor-unit conversion (rejects sub-cent amounts)</li>
 *   <li>Strict {@code Idempotency-Key} forwarding</li>
 *   <li>Fail-safe mapping: {@code pending}/{@code in_transit}/{@code 3xx}/{@code 409}/
 *       {@code 429}/{@code 5xx}/timeouts return {@code UNKNOWN} for reconciliation</li>
 * </ul>
 */
@Component
@ConditionalOnProperty(name = "trustrail.gateway.finance-connector.mode", havingValue = "stripe")
public class StripeFinanceConnector implements FinanceConnector {

    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    private final URI baseUri;
    private final String secretKey;
    private final String trustedPublicKeyX509Base64;
    private final ObjectMapper objectMapper;
    private final HttpClient httpClient;

    @Autowired
    public StripeFinanceConnector(
            ObjectMapper objectMapper,
            @Nullable GatewaySigningProvider gatewaySigner,
            @Value("${trustrail.gateway.finance-connector.stripe.base-url:https://api.stripe.com}") String baseUrl,
            @Value("${trustrail.gateway.finance-connector.stripe.secret-key:}") String secretKey,
            @Value("${trustrail.gateway.finance-connector.stripe.allow-live-keys:false}") boolean allowLiveKeys,
            @Value("${trustrail.gateway.finance-connector.stripe.trusted-public-key-x509-base64:}") String configuredPubKey) {
        this(objectMapper,
                (configuredPubKey != null && !configuredPubKey.isBlank())
                        ? configuredPubKey.trim()
                        : (gatewaySigner == null ? "" : gatewaySigner.publicKeyX509Base64()),
                baseUrl,
                secretKey,
                allowLiveKeys,
                null);
    }

    StripeFinanceConnector(
            ObjectMapper objectMapper,
            String trustedPublicKeyX509Base64,
            String baseUrl,
            String secretKey,
            boolean allowLiveKeys,
            @Nullable SSLContext sslContext) {
        this.objectMapper = objectMapper;
        this.trustedPublicKeyX509Base64 = trustedPublicKeyX509Base64 == null ? "" : trustedPublicKeyX509Base64.trim();
        this.secretKey = secretKey == null ? "" : secretKey.trim();
        this.baseUri = HttpFinanceConnector.validateHttpsBaseUri(
                baseUrl, "trustrail.gateway.finance-connector.stripe.base-url");
        if (this.secretKey.isBlank()) {
            throw new IllegalStateException("Stripe secret key is required (failing closed)");
        }
        if (!allowLiveKeys && this.secretKey.startsWith("sk_live_")) {
            throw new IllegalStateException(
                    "Stripe live key rejected while allow-live-keys=false (safety guard)");
        }
        if (this.trustedPublicKeyX509Base64.isBlank()) {
            throw new IllegalStateException(
                    "StripeFinanceConnector requires a trusted customer Ed25519 public key (failing closed)");
        }
        HttpClient.Builder builder = HttpClient.newBuilder()
                .connectTimeout(TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER);
        if (sslContext != null) {
            builder.sslContext(sslContext);
        }
        this.httpClient = builder.build();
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
        if (coSignInput == null || localCoSignature == null || localCoSignature.isBlank()
                || !GatewaySigner.verifyEd25519(
                        trustedPublicKeyX509Base64,
                        coSignInput.getBytes(StandardCharsets.UTF_8),
                        localCoSignature)) {
            throw new SecurityException(
                    "StripeFinanceConnector rejected payout: invalid or missing customer Ed25519 co-signature");
        }
        long minorUnits;
        try {
            minorUnits = amount.movePointRight(2).longValueExact();
            if (minorUnits <= 0) {
                throw new IllegalArgumentException("Amount must be positive");
            }
        } catch (RuntimeException exception) {
            return new GatewayModels.ExecutionOutcome(
                    "FAILED", idempotencyReference, "Invalid payout amount precision: " + amount);
        }

        String form = "amount=" + minorUnits
                + "&currency=" + encode(currency.toLowerCase(Locale.ROOT))
                + "&metadata[trustrail_jti]=" + encode(jti)
                + "&metadata[idempotency_ref]=" + encode(idempotencyReference)
                + "&metadata[beneficiary_fingerprint]=" + encode(beneficiaryFingerprint);

        try {
            HttpRequest request = HttpRequest.newBuilder(URI.create(baseUri + "/v1/payouts"))
                    .timeout(TIMEOUT)
                    .header("Authorization", "Bearer " + secretKey)
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .header("Idempotency-Key", idempotencyReference)
                    .POST(HttpRequest.BodyPublishers.ofString(form, StandardCharsets.UTF_8))
                    .build();
            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            int code = response.statusCode();
            if (code >= 200 && code < 300) {
                return mapPayoutResponse(response.body(), idempotencyReference);
            }
            if (code == 400 || code == 401 || code == 402 || code == 403 || code == 422) {
                return new GatewayModels.ExecutionOutcome(
                        "FAILED", idempotencyReference, "Stripe rejected payout with HTTP " + code);
            }
            return new GatewayModels.ExecutionOutcome(
                    "UNKNOWN", idempotencyReference, "Ambiguous Stripe HTTP " + code + "; reconcile before retry");
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            return new GatewayModels.ExecutionOutcome("UNKNOWN", idempotencyReference, "Interrupted awaiting Stripe");
        } catch (Exception exception) {
            return new GatewayModels.ExecutionOutcome(
                    "UNKNOWN", idempotencyReference, "Stripe transport error: " + exception.getMessage());
        }
    }

    @Override
    public String queryStatus(String executionReference) {
        if (executionReference == null || executionReference.isBlank()) {
            return "UNKNOWN";
        }
        try {
            HttpRequest request = HttpRequest.newBuilder(
                            URI.create(baseUri + "/v1/payouts/" + encode(executionReference)))
                    .timeout(TIMEOUT)
                    .header("Authorization", "Bearer " + secretKey)
                    .GET()
                    .build();
            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (response.statusCode() < 200 || response.statusCode() >= 300) {
                return "UNKNOWN";
            }
            JsonNode node = objectMapper.readTree(response.body());
            return mapStripeStatus(node.path("status").asText(""));
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            return "UNKNOWN";
        } catch (Exception exception) {
            return "UNKNOWN";
        }
    }

    private GatewayModels.ExecutionOutcome mapPayoutResponse(String body, String defaultRef) {
        try {
            JsonNode node = objectMapper.readTree(body);
            String payoutId = node.path("id").asText(defaultRef);
            if (payoutId == null || payoutId.isBlank()) {
                payoutId = defaultRef;
            }
            String stripeStatus = node.path("status").asText("");
            String mapped = mapStripeStatus(stripeStatus);
            return new GatewayModels.ExecutionOutcome(
                    mapped, payoutId, "Stripe payout status=" + stripeStatus);
        } catch (Exception exception) {
            return new GatewayModels.ExecutionOutcome(
                    "UNKNOWN", defaultRef, "Malformed Stripe JSON response; reconcile before retry");
        }
    }

    private static String mapStripeStatus(String status) {
        if (status == null) {
            return "UNKNOWN";
        }
        return switch (status.trim().toLowerCase(Locale.ROOT)) {
            case "paid" -> "SUCCEEDED";
            case "failed", "canceled" -> "FAILED";
            default -> "UNKNOWN"; // pending, in_transit, or unrecognized must reconcile
        };
    }

    private static String encode(String value) {
        return URLEncoder.encode(value == null ? "" : value, StandardCharsets.UTF_8);
    }
}
