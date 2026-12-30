package com.trustrail.gateway;

import java.math.BigDecimal;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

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
 * <p>Explicitly separates {@code connect_transfer} ({@code POST /v1/transfers},
 * {@code destination=acct_*}) for third-party vendor payouts from {@code payout}
 * ({@code POST /v1/payouts}, {@code destination=ba_*}/{@code card_*}) for verified
 * own/connected bank accounts, and enforces beneficiary lifecycle checks
 * ({@code verified=true}, {@code status=ACTIVE}, {@code supplierId} match,
 * and cooling-off {@code activatesAt <= now}) before any outbound HTTP call.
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

    public record BeneficiaryDestination(
            String supplierId,
            String destinationId,
            boolean verified,
            String status,
            String activatesAt) { }

    private static final Duration TIMEOUT = Duration.ofSeconds(10);
    private static final Set<String> ALLOWED_STATUSES = Set.of("ACTIVE", "REVOKED");

    private final URI baseUri;
    private final String secretKey;
    private final String trustedPublicKeyX509Base64;
    private final Rail rail;
    private final Map<String, BeneficiaryDestination> beneficiaryDestinations;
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
            Map<String, BeneficiaryDestination> beneficiaryDestinations,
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
        throw new SecurityException(
                "StripeFinanceConnector disables legacy unbound execute(); use executeBound() with verified supplierId");
    }

    @Override
    public GatewayModels.ExecutionOutcome executeBound(
            String jti,
            String idempotencyReference,
            BigDecimal amount,
            String currency,
            @Nullable String supplierId,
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
        BeneficiaryDestination destination = beneficiaryDestinations.get(normalizedFingerprint);
        if (destination == null) {
            throw new SecurityException(
                    "StripeFinanceConnector rejected execution: unmapped/unverified beneficiaryFingerprint="
                            + normalizedFingerprint);
        }
        enforceDestinationLifecycle(destination, supplierId, normalizedFingerprint);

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
                .append("&destination=").append(encode(destination.destinationId()));
        if (rail == Rail.CONNECT_TRANSFER) {
            form.append("&transfer_group=").append(encode(idempotencyReference));
        }
        form.append("&metadata[trustrail_jti]=").append(encode(jti))
                .append("&metadata[idempotency_ref]=").append(encode(idempotencyReference))
                .append("&metadata[beneficiary_fingerprint]=").append(encode(normalizedFingerprint));
        if (!destination.supplierId().isBlank()) {
            form.append("&metadata[supplier_id]=").append(encode(destination.supplierId()));
        }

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
        String ref = executionReference.trim();
        boolean isProviderId = rail == Rail.CONNECT_TRANSFER ? ref.startsWith("tr_") : ref.startsWith("po_");
        if (!isProviderId) {
            return queryByIdempotencyReference(ref);
        }
        String endpoint = rail == Rail.CONNECT_TRANSFER ? "/v1/transfers/" : "/v1/payouts/";
        try {
            HttpRequest request = HttpRequest.newBuilder(
                            URI.create(baseUri + endpoint + encode(ref)))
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

    /**
     * Resolves ambiguous transport-timeout executions stored with a local reference
     * ({@code TR-...}) by querying Stripe's list endpoint and matching
     * {@code transfer_group} or {@code metadata.idempotency_ref} (N-04, F-06).
     */
    private String queryByIdempotencyReference(String idempotencyRef) {
        String path = rail == Rail.CONNECT_TRANSFER
                ? "/v1/transfers?transfer_group=" + encode(idempotencyRef) + "&limit=10"
                : "/v1/payouts?limit=100";
        try {
            HttpRequest request = HttpRequest.newBuilder(URI.create(baseUri + path))
                    .timeout(TIMEOUT)
                    .header("Authorization", "Bearer " + secretKey)
                    .GET()
                    .build();
            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (response.statusCode() < 200 || response.statusCode() >= 300) {
                return "UNKNOWN";
            }
            JsonNode data = objectMapper.readTree(response.body()).path("data");
            if (!data.isArray()) {
                return "UNKNOWN";
            }
            for (JsonNode item : data) {
                String metaRef = item.path("metadata").path("idempotency_ref").asText("");
                String group = item.path("transfer_group").asText("");
                if (idempotencyRef.equals(metaRef)
                        || (rail == Rail.CONNECT_TRANSFER && idempotencyRef.equals(group))) {
                    return rail == Rail.CONNECT_TRANSFER
                            ? mapTransferStatus(item)
                            : mapPayoutStatus(item.path("status").asText(""));
                }
            }
            return "UNKNOWN";
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            return "UNKNOWN";
        } catch (Exception exception) {
            return "UNKNOWN";
        }
    }

    private static void enforceDestinationLifecycle(
            BeneficiaryDestination destination, @Nullable String supplierId, String fingerprint) {
        if (!destination.verified()) {
            throw new SecurityException(
                    "StripeFinanceConnector rejected execution: beneficiary is not verified (" + fingerprint + ")");
        }
        if (!"ACTIVE".equals(destination.status())) {
            throw new SecurityException(
                    "StripeFinanceConnector rejected execution: beneficiary status is "
                            + destination.status() + " (" + fingerprint + ")");
        }
        if (supplierId == null || supplierId.isBlank()) {
            throw new SecurityException(
                    "StripeFinanceConnector rejected execution: supplierId is mandatory for bound execution");
        }
        if (!destination.supplierId().equals(supplierId.trim())) {
            throw new SecurityException(
                    "StripeFinanceConnector rejected execution: beneficiary supplierId mismatch for " + fingerprint);
        }
        if (!destination.activatesAt().isBlank()) {
            Instant activates = Instant.parse(destination.activatesAt());
            if (activates.isAfter(Instant.now())) {
                throw new SecurityException(
                        "StripeFinanceConnector rejected execution: beneficiary is still in cooling-off until "
                                + activates);
            }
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
            default -> "UNKNOWN";
        };
    }

    private static Map<String, BeneficiaryDestination> parseDestinations(ObjectMapper mapper, String rawJson) {
        if (rawJson == null || rawJson.isBlank()) {
            throw new IllegalStateException(
                    "Stripe beneficiary-destinations-json is required to bind executions to verified destinations (failing closed)");
        }
        try {
            return mapper.readValue(rawJson.trim(),
                    new TypeReference<LinkedHashMap<String, BeneficiaryDestination>>() { });
        } catch (Exception exception) {
            throw new IllegalStateException(
                    "Invalid Stripe beneficiary-destinations-json configuration (failing closed)", exception);
        }
    }

    private static Map<String, BeneficiaryDestination> validateDestinations(
            Rail rail, Map<String, BeneficiaryDestination> raw) {
        if (raw == null || raw.isEmpty()) {
            throw new IllegalStateException(
                    "Stripe beneficiary destination map must not be empty (failing closed)");
        }
        Map<String, BeneficiaryDestination> normalized = new LinkedHashMap<>();
        for (Map.Entry<String, BeneficiaryDestination> entry : raw.entrySet()) {
            String fp = entry.getKey() == null ? "" : entry.getKey().trim();
            BeneficiaryDestination dest = entry.getValue();
            if (fp.isBlank() || dest == null || dest.destinationId() == null || dest.destinationId().isBlank()) {
                throw new IllegalStateException("Stripe beneficiary destination entry must not be blank");
            }
            String supplierId = dest.supplierId() == null ? "" : dest.supplierId().trim();
            if (supplierId.isBlank()) {
                throw new IllegalStateException(
                        "Stripe supplierId for beneficiary " + fp + " is mandatory (failing closed)");
            }
            String destId = dest.destinationId().trim();
            if (rail == Rail.CONNECT_TRANSFER) {
                if (!destId.startsWith("acct_") || destId.length() <= 5) {
                    throw new IllegalStateException(
                            "Stripe connect_transfer destination for " + fp + " must start with 'acct_'");
                }
            } else {
                boolean validPayoutDest = (destId.startsWith("ba_") && destId.length() > 3)
                        || (destId.startsWith("card_") && destId.length() > 5);
                if (!validPayoutDest) {
                    throw new IllegalStateException(
                            "Stripe payout destination for " + fp + " must start with 'ba_' or 'card_'");
                }
            }
            String status = (dest.status() == null || dest.status().isBlank())
                    ? "ACTIVE"
                    : dest.status().trim().toUpperCase(Locale.ROOT);
            if (!ALLOWED_STATUSES.contains(status)) {
                throw new IllegalStateException(
                        "Stripe status for beneficiary " + fp + " must be one of " + ALLOWED_STATUSES);
            }
            String activatesAt = dest.activatesAt() == null ? "" : dest.activatesAt().trim();
            if (!activatesAt.isBlank()) {
                Instant.parse(activatesAt);
            }
            normalized.put(fp, new BeneficiaryDestination(
                    supplierId, destId, dest.verified(), status, activatesAt));
        }
        return Collections.unmodifiableMap(normalized);
    }

    private static String encode(String value) {
        return URLEncoder.encode(value == null ? "" : value, StandardCharsets.UTF_8);
    }
}
