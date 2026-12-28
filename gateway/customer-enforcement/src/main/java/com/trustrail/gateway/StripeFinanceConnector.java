package com.trustrail.gateway;

import java.math.BigDecimal;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

import javax.net.ssl.SSLContext;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.lang.Nullable;
import org.springframework.stereotype.Component;

/**
 * Stripe beneficiary-bound {@link FinanceConnector} using pure JDK {@link HttpClient}
 * (no extra SDK dependency surface).
 *
 * <p>Activated via {@code trustrail.gateway.finance-connector.mode=stripe}.
 * Explicitly distinguishes Stripe's two money-movement rails:
 * <ul>
 *   <li>{@code connect_transfer} (default) — pays a verified third-party supplier/vendor
 *       connected account via {@code POST /v1/transfers} with {@code destination=acct_...}</li>
 *   <li>{@code payout} — pays a verified platform/connected external bank account or card
 *       via {@code POST /v1/payouts} with {@code destination=ba_...} or {@code card_...}</li>
 * </ul>
 * Enforces:
 * <ul>
 *   <li>HTTPS-only base URL, no userInfo/fragment, and {@code Redirect.NEVER}</li>
 *   <li>Mandatory local Ed25519 co-signature verification before any network call</li>
 *   <li>Mandatory server-configured {@code beneficiaryFingerprint -> destination} binding;
 *       unmapped beneficiaries fail closed with zero outbound calls</li>
 *   <li>{@code allow-live-keys=false} safety default rejecting {@code sk_live_*} keys</li>
 *   <li>Exact minor-unit conversion (rejects sub-cent amounts) and {@code Idempotency-Key}</li>
 *   <li>Fail-safe mapping: ambiguous statuses ({@code pending}/{@code in_transit}/{@code 3xx}/
 *       {@code 409}/{@code 429}/{@code 5xx}/timeouts) return {@code UNKNOWN} for reconciliation</li>
 * </ul>
 */
@Component
@ConditionalOnProperty(name = "trustrail.gateway.finance-connector.mode", havingValue = "stripe")
public class StripeFinanceConnector implements FinanceConnector {

    public enum Rail {
        CONNECT_TRANSFER,
        PAYOUT;

        static Rail parse(String raw) {
            if (raw == null || raw.isBlank()) {
                return CONNECT_TRANSFER;
            }
            return switch (raw.trim().toLowerCase(Locale.ROOT)) {
                case "connect_transfer", "transfer" -> CONNECT_TRANSFER;
                case "payout" -> PAYOUT;
                default -> throw new IllegalStateException(
                        "Invalid Stripe rail '" + raw + "'; expected 'connect_transfer' or 'payout'");
            };
        }
    }

    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    private final URI baseUri;
    private final String secretKey;
    private final String trustedPublicKeyX509Base64;
    private final Rail rail;
    private final Map<String, String> beneficiaryDestinations;
    private final ObjectMapper objectMapper;
    private final HttpClient httpClient;

    @Autowired
    public StripeFinanceConnector(
            ObjectMapper objectMapper,
            @Nullable GatewaySigningProvider gatewaySigner,
            @Value("${trustrail.gateway.finance-connector.stripe.base-url:https://api.stripe.com}") String baseUrl,
            @Value("${trustrail.gateway.finance-connector.stripe.secret-key:}") String secretKey,
            @Value("${trustrail.gateway.finance-connector.stripe.allow-live-keys:false}") boolean allowLiveKeys,
            @Value("${trustrail.gateway.finance-connector.stripe.rail:connect_transfer}") String rail,
            @Value("${trustrail.gateway.finance-connector.stripe.trusted-public-key-x509-base64:}") String configuredPubKey,
            @Value("${trustrail.gateway.finance-connector.stripe.beneficiary-destinations-json:}") String beneficiaryDestinationsJson) {
        this(objectMapper,
                (configuredPubKey != null && !configuredPubKey.isBlank())
                        ? configuredPubKey.trim()
                        : (gatewaySigner == null ? "" : gatewaySigner.publicKeyX509Base64()),
                baseUrl,
                secretKey,
                allowLiveKeys,
                Rail.parse(rail),
                parseDestinations(objectMapper, beneficiaryDestinationsJson),
                null);
    }

    StripeFinanceConnector(
            ObjectMapper objectMapper,
            String trustedPublicKeyX509Base64,
            String baseUrl,
            String secretKey,
            boolean allowLiveKeys,
            Rail rail,
            Map<String, String> beneficiaryDestinations,
            @Nullable SSLContext sslContext) {
        this.objectMapper = objectMapper;
        this.trustedPublicKeyX509Base64 = trustedPublicKeyX509Base64 == null ? "" : trustedPublicKeyX509Base64.trim();
        this.secretKey = secretKey == null ? "" : secretKey.trim();
        this.rail = rail == null ? Rail.CONNECT_TRANSFER : rail;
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
        this.beneficiaryDestinations = validateDestinations(this.rail, beneficiaryDestinations);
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
                    "StripeFinanceConnector rejected execution: invalid or missing customer Ed25519 co-signature");
        }
        String normalizedFingerprint = beneficiaryFingerprint == null ? "" : beneficiaryFingerprint.trim();
        String destination = beneficiaryDestinations.get(normalizedFingerprint);
        if (destination == null) {
            throw new SecurityException(
                    "StripeFinanceConnector rejected execution: unmapped/unverified beneficiaryFingerprint="
                            + normalizedFingerprint);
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

        StringBuilder form = new StringBuilder();
        form.append("amount=").append(minorUnits)
                .append("&currency=").append(encode(currency.toLowerCase(Locale.ROOT)))
                .append("&destination=").append(encode(destination));
        if (rail == Rail.CONNECT_TRANSFER) {
            form.append("&transfer_group=").append(encode(idempotencyReference));
        }
        form.append("&metadata[trustrail_jti]=").append(encode(jti))
                .append("&metadata[idempotency_ref]=").append(encode(idempotencyReference))
                .append("&metadata[beneficiary_fingerprint]=").append(encode(normalizedFingerprint));

        String endpoint = rail == Rail.CONNECT_TRANSFER ? "/v1/transfers" : "/v1/payouts";
        try {
            HttpRequest request = HttpRequest.newBuilder(URI.create(baseUri + endpoint))
                    .timeout(TIMEOUT)
                    .header("Authorization", "Bearer " + secretKey)
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .header("Idempotency-Key", idempotencyReference)
                    .POST(HttpRequest.BodyPublishers.ofString(form.toString(), StandardCharsets.UTF_8))
                    .build();
            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            int code = response.statusCode();
            if (code >= 200 && code < 300) {
                return mapSuccessResponse(response.body(), idempotencyReference);
            }
            if (code == 400 || code == 401 || code == 402 || code == 403 || code == 422) {
                return new GatewayModels.ExecutionOutcome(
                        "FAILED", idempotencyReference, "Stripe rejected " + rail + " with HTTP " + code);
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
        String endpoint = rail == Rail.CONNECT_TRANSFER ? "/v1/transfers/" : "/v1/payouts/";
        try {
            HttpRequest request = HttpRequest.newBuilder(
                            URI.create(baseUri + endpoint + encode(executionReference)))
                    .timeout(TIMEOUT)
                    .header("Authorization", "Bearer " + secretKey)
                    .GET()
                    .build();
            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (response.statusCode() < 200 || response.statusCode() >= 300) {
                return "UNKNOWN";
            }
            JsonNode node = objectMapper.readTree(response.body());
            return rail == Rail.CONNECT_TRANSFER ? mapTransferStatus(node) : mapPayoutStatus(node.path("status").asText(""));
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            return "UNKNOWN";
        } catch (Exception exception) {
            return "UNKNOWN";
        }
    }

    private GatewayModels.ExecutionOutcome mapSuccessResponse(String body, String defaultRef) {
        try {
            JsonNode node = objectMapper.readTree(body);
            String id = node.path("id").asText(defaultRef);
            if (id == null || id.isBlank()) {
                id = defaultRef;
            }
            if (rail == Rail.CONNECT_TRANSFER) {
                String mapped = mapTransferStatus(node);
                return new GatewayModels.ExecutionOutcome(mapped, id, "Stripe transfer id=" + id);
            }
            String stripeStatus = node.path("status").asText("");
            return new GatewayModels.ExecutionOutcome(
                    mapPayoutStatus(stripeStatus), id, "Stripe payout status=" + stripeStatus);
        } catch (Exception exception) {
            return new GatewayModels.ExecutionOutcome(
                    "UNKNOWN", defaultRef, "Malformed Stripe JSON response; reconcile before retry");
        }
    }

    private static String mapTransferStatus(JsonNode node) {
        String id = node.path("id").asText("");
        if (!id.startsWith("tr_")) {
            return "UNKNOWN";
        }
        return node.path("reversed").asBoolean(false) ? "FAILED" : "SUCCEEDED";
    }

    private static String mapPayoutStatus(String status) {
        if (status == null) {
            return "UNKNOWN";
        }
        return switch (status.trim().toLowerCase(Locale.ROOT)) {
            case "paid" -> "SUCCEEDED";
            case "failed", "canceled" -> "FAILED";
            default -> "UNKNOWN"; // pending, in_transit, or unrecognized must reconcile
        };
    }

    private static Map<String, String> parseDestinations(ObjectMapper mapper, String rawJson) {
        if (rawJson == null || rawJson.isBlank()) {
            throw new IllegalStateException(
                    "Stripe beneficiary-destinations-json is required to bind executions to verified destinations (failing closed)");
        }
        try {
            return mapper.readValue(rawJson.trim(), new TypeReference<LinkedHashMap<String, String>>() { });
        } catch (Exception exception) {
            throw new IllegalStateException(
                    "Invalid Stripe beneficiary-destinations-json configuration (failing closed)", exception);
        }
    }

    private static Map<String, String> validateDestinations(Rail rail, Map<String, String> raw) {
        if (raw == null || raw.isEmpty()) {
            throw new IllegalStateException(
                    "Stripe beneficiary destination map must not be empty (failing closed)");
        }
        Map<String, String> normalized = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : raw.entrySet()) {
            String fp = entry.getKey() == null ? "" : entry.getKey().trim();
            String dest = entry.getValue() == null ? "" : entry.getValue().trim();
            if (fp.isBlank() || dest.isBlank()) {
                throw new IllegalStateException("Stripe beneficiary destination entry must not be blank");
            }
            if (rail == Rail.CONNECT_TRANSFER) {
                if (!dest.startsWith("acct_") || dest.length() <= 5) {
                    throw new IllegalStateException(
                            "Stripe connect_transfer destination for " + fp + " must start with 'acct_'");
                }
            } else {
                boolean validPayoutDest = (dest.startsWith("ba_") && dest.length() > 3)
                        || (dest.startsWith("card_") && dest.length() > 5);
                if (!validPayoutDest) {
                    throw new IllegalStateException(
                            "Stripe payout destination for " + fp + " must start with 'ba_' or 'card_'");
                }
            }
            normalized.put(fp, dest);
        }
        return Collections.unmodifiableMap(normalized);
    }

    private static String encode(String value) {
        return URLEncoder.encode(value == null ? "" : value, StandardCharsets.UTF_8);
    }
}
