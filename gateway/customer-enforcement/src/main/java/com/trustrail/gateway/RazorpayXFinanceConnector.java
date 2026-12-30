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
import java.util.Base64;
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
 * RazorpayX Payouts v1 ({@code /v1/payouts}) implementation of {@link FinanceConnector}
 * using pure JDK {@link HttpClient} (no extra SDK dependency surface).
 *
 * <p>Enforces beneficiary lifecycle checks before any outbound HTTP call:
 * {@code verified=true}, {@code status=ACTIVE} (rejects {@code REVOKED}),
 * exact {@code supplierId} binding (when invoked via {@link #executeBound}),
 * and cooling-off ({@code activatesAt <= now}).
 */
@Component
@ConditionalOnProperty(name = "trustrail.gateway.finance-connector.mode", havingValue = "razorpayx")
public class RazorpayXFinanceConnector implements FinanceConnector {

    public record BeneficiaryDestination(
            String supplierId,
            String fundAccountId,
            String mode,
            String purpose,
            boolean verified,
            String status,
            String activatesAt) { }

    private static final Duration TIMEOUT = Duration.ofSeconds(10);
    private static final Set<String> ALLOWED_MODES = Set.of("NEFT", "RTGS", "IMPS", "UPI");
    private static final Set<String> ALLOWED_STATUSES = Set.of("ACTIVE", "REVOKED");

    private final URI baseUri;
    private final String authorizationHeader;
    private final String accountNumber;
    private final String trustedPublicKeyX509Base64;
    private final Map<String, BeneficiaryDestination> beneficiaryDestinations;
    private final ObjectMapper objectMapper;
    private final HttpClient httpClient;

    @Autowired
    public RazorpayXFinanceConnector(
            ObjectMapper objectMapper,
            @Nullable GatewaySigningProvider gatewaySigner,
            @Value("${trustrail.gateway.finance-connector.razorpayx.base-url:https://api.razorpay.com}") String baseUrl,
            @Value("${trustrail.gateway.finance-connector.razorpayx.key-id:}") String keyId,
            @Value("${trustrail.gateway.finance-connector.razorpayx.key-secret:}") String keySecret,
            @Value("${trustrail.gateway.finance-connector.razorpayx.account-number:}") String accountNumber,
            @Value("${trustrail.gateway.finance-connector.razorpayx.allow-live-keys:false}") boolean allowLiveKeys,
            @Value("${trustrail.gateway.finance-connector.razorpayx.trusted-public-key-x509-base64:}") String configuredPubKey,
            @Value("${trustrail.gateway.finance-connector.razorpayx.beneficiary-destinations-json:}") String beneficiaryDestinationsJson) {
        this(objectMapper,
                (configuredPubKey != null && !configuredPubKey.isBlank())
                        ? configuredPubKey.trim()
                        : (gatewaySigner == null ? "" : gatewaySigner.publicKeyX509Base64()),
                baseUrl,
                keyId,
                keySecret,
                accountNumber,
                allowLiveKeys,
                parseAndValidateDestinations(objectMapper, beneficiaryDestinationsJson),
                null);
    }

    RazorpayXFinanceConnector(
            ObjectMapper objectMapper,
            String trustedPublicKeyX509Base64,
            String baseUrl,
            String keyId,
            String keySecret,
            String accountNumber,
            boolean allowLiveKeys,
            Map<String, BeneficiaryDestination> beneficiaryDestinations,
            @Nullable SSLContext sslContext) {
        this.objectMapper = objectMapper;
        this.trustedPublicKeyX509Base64 = trustedPublicKeyX509Base64 == null ? "" : trustedPublicKeyX509Base64.trim();
        String trimmedKeyId = keyId == null ? "" : keyId.trim();
        String trimmedKeySecret = keySecret == null ? "" : keySecret.trim();
        this.accountNumber = accountNumber == null ? "" : accountNumber.trim();
        this.baseUri = HttpFinanceConnector.validateHttpsBaseUri(
                baseUrl, "trustrail.gateway.finance-connector.razorpayx.base-url");
        if (trimmedKeyId.isBlank() || trimmedKeySecret.isBlank()) {
            throw new IllegalStateException("RazorpayX key-id and key-secret are required (failing closed)");
        }
        if (this.accountNumber.isBlank()) {
            throw new IllegalStateException("RazorpayX account-number is required (failing closed)");
        }
        if (!allowLiveKeys && trimmedKeyId.startsWith("rzp_live_")) {
            throw new IllegalStateException(
                    "RazorpayX live key rejected while allow-live-keys=false (safety guard)");
        }
        if (this.trustedPublicKeyX509Base64.isBlank()) {
            throw new IllegalStateException(
                    "RazorpayXFinanceConnector requires a trusted customer Ed25519 public key (failing closed)");
        }
        this.beneficiaryDestinations = validateDestinationsMap(beneficiaryDestinations);
        String credentials = trimmedKeyId + ":" + trimmedKeySecret;
        this.authorizationHeader = "Basic " + Base64.getEncoder()
                .encodeToString(credentials.getBytes(StandardCharsets.UTF_8));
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
                "RazorpayXFinanceConnector disables legacy unbound execute(); use executeBound() with verified supplierId");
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
                    "RazorpayXFinanceConnector rejected payout: invalid or missing customer Ed25519 co-signature");
        }
        String normalizedFingerprint = beneficiaryFingerprint == null ? "" : beneficiaryFingerprint.trim();
        BeneficiaryDestination destination = beneficiaryDestinations.get(normalizedFingerprint);
        if (destination == null) {
            throw new SecurityException(
                    "RazorpayXFinanceConnector rejected payout: unmapped/unverified beneficiaryFingerprint="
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

        Map<String, Object> notes = new LinkedHashMap<>();
        notes.put("trustrail_jti", jti);
        notes.put("beneficiary_fingerprint", normalizedFingerprint);
        if (!destination.supplierId().isBlank()) {
            notes.put("supplier_id", destination.supplierId());
        }

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("account_number", accountNumber);
        payload.put("fund_account_id", destination.fundAccountId());
        payload.put("amount", minorUnits);
        payload.put("currency", currency == null ? "" : currency.trim().toUpperCase(Locale.ROOT));
        payload.put("mode", destination.mode());
        payload.put("purpose", destination.purpose());
        payload.put("queue_if_low_balance", false);
        payload.put("reference_id", idempotencyReference);
        payload.put("notes", notes);

        try {
            String jsonBody = objectMapper.writeValueAsString(payload);
            HttpRequest request = HttpRequest.newBuilder(URI.create(baseUri + "/v1/payouts"))
                    .timeout(TIMEOUT)
                    .header("Authorization", authorizationHeader)
                    .header("Content-Type", "application/json")
                    .header("X-Payout-Idempotency", idempotencyReference)
                    .POST(HttpRequest.BodyPublishers.ofString(jsonBody, StandardCharsets.UTF_8))
                    .build();
            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            int code = response.statusCode();
            if (code >= 200 && code < 300) {
                return mapPayoutResponse(response.body(), idempotencyReference);
            }
            if (code == 400 || code == 401 || code == 403 || code == 422) {
                return new GatewayModels.ExecutionOutcome(
                        "FAILED", idempotencyReference, "RazorpayX rejected payout with HTTP " + code);
            }
            return new GatewayModels.ExecutionOutcome(
                    "UNKNOWN", idempotencyReference, "Ambiguous RazorpayX HTTP " + code + "; reconcile before retry");
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            return new GatewayModels.ExecutionOutcome("UNKNOWN", idempotencyReference, "Interrupted awaiting RazorpayX");
        } catch (Exception exception) {
            return new GatewayModels.ExecutionOutcome(
                    "UNKNOWN", idempotencyReference, "RazorpayX transport error: " + exception.getMessage());
        }
    }

    @Override
    public String queryStatus(String executionReference) {
        if (executionReference == null || executionReference.isBlank()) {
            return "UNKNOWN";
        }
        String ref = executionReference.trim();
        if (!ref.startsWith("pout_")) {
            return queryByReferenceId(ref);
        }
        try {
            HttpRequest request = HttpRequest.newBuilder(
                            URI.create(baseUri + "/v1/payouts/" + encode(ref)))
                    .timeout(TIMEOUT)
                    .header("Authorization", authorizationHeader)
                    .GET()
                    .build();
            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (response.statusCode() < 200 || response.statusCode() >= 300) {
                return "UNKNOWN";
            }
            JsonNode node = objectMapper.readTree(response.body());
            return mapRazorpayStatus(node.path("status").asText(""));
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            return "UNKNOWN";
        } catch (Exception exception) {
            return "UNKNOWN";
        }
    }

    /**
     * Resolves ambiguous transport-timeout payouts stored with a local reference
     * ({@code TR-...}) via {@code GET /v1/payouts?account_number=...&reference_id=...}
     * (N-04, F-06).
     */
    private String queryByReferenceId(String referenceId) {
        String path = "/v1/payouts?account_number=" + encode(accountNumber)
                + "&reference_id=" + encode(referenceId);
        try {
            HttpRequest request = HttpRequest.newBuilder(URI.create(baseUri + path))
                    .timeout(TIMEOUT)
                    .header("Authorization", authorizationHeader)
                    .GET()
                    .build();
            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (response.statusCode() < 200 || response.statusCode() >= 300) {
                return "UNKNOWN";
            }
            JsonNode items = objectMapper.readTree(response.body()).path("items");
            if (!items.isArray()) {
                return "UNKNOWN";
            }
            for (JsonNode item : items) {
                if (referenceId.equals(item.path("reference_id").asText(""))) {
                    return mapRazorpayStatus(item.path("status").asText(""));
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
                    "RazorpayXFinanceConnector rejected payout: beneficiary is not verified (" + fingerprint + ")");
        }
        if (!"ACTIVE".equals(destination.status())) {
            throw new SecurityException(
                    "RazorpayXFinanceConnector rejected payout: beneficiary status is "
                            + destination.status() + " (" + fingerprint + ")");
        }
        if (supplierId == null || supplierId.isBlank()) {
            throw new SecurityException(
                    "RazorpayXFinanceConnector rejected payout: supplierId is mandatory for bound execution");
        }
        if (!destination.supplierId().equals(supplierId.trim())) {
            throw new SecurityException(
                    "RazorpayXFinanceConnector rejected payout: beneficiary supplierId mismatch for " + fingerprint);
        }
        if (!destination.activatesAt().isBlank()) {
            Instant activates = Instant.parse(destination.activatesAt());
            if (activates.isAfter(Instant.now())) {
                throw new SecurityException(
                        "RazorpayXFinanceConnector rejected payout: beneficiary is still in cooling-off until "
                                + activates);
            }
        }
    }

    private GatewayModels.ExecutionOutcome mapPayoutResponse(String body, String defaultRef) {
        try {
            JsonNode node = objectMapper.readTree(body);
            String payoutId = node.path("id").asText(defaultRef);
            if (payoutId == null || payoutId.isBlank()) {
                payoutId = defaultRef;
            }
            String razorpayStatus = node.path("status").asText("");
            String mapped = mapRazorpayStatus(razorpayStatus);
            return new GatewayModels.ExecutionOutcome(
                    mapped, payoutId, "RazorpayX payout status=" + razorpayStatus);
        } catch (Exception exception) {
            return new GatewayModels.ExecutionOutcome(
                    "UNKNOWN", defaultRef, "Malformed RazorpayX JSON response; reconcile before retry");
        }
    }

    private static Map<String, BeneficiaryDestination> parseAndValidateDestinations(
            ObjectMapper objectMapper, String rawJson) {
        if (rawJson == null || rawJson.isBlank()) {
            throw new IllegalStateException(
                    "RazorpayX beneficiary-destinations-json is required to bind payouts to verified fund accounts (failing closed)");
        }
        try {
            Map<String, BeneficiaryDestination> parsed = objectMapper.readValue(
                    rawJson.trim(), new TypeReference<LinkedHashMap<String, BeneficiaryDestination>>() { });
            return validateDestinationsMap(parsed);
        } catch (IllegalStateException exception) {
            throw exception;
        } catch (Exception exception) {
            throw new IllegalStateException(
                    "Invalid RazorpayX beneficiary-destinations-json configuration (failing closed)", exception);
        }
    }

    private static Map<String, BeneficiaryDestination> validateDestinationsMap(
            Map<String, BeneficiaryDestination> raw) {
        if (raw == null || raw.isEmpty()) {
            throw new IllegalStateException(
                    "RazorpayX beneficiary destination map must not be empty (failing closed)");
        }
        Map<String, BeneficiaryDestination> normalized = new LinkedHashMap<>();
        for (Map.Entry<String, BeneficiaryDestination> entry : raw.entrySet()) {
            String fp = entry.getKey() == null ? "" : entry.getKey().trim();
            BeneficiaryDestination dest = entry.getValue();
            if (fp.isBlank() || dest == null) {
                throw new IllegalStateException("RazorpayX beneficiary destination entry must not be blank/null");
            }
            String supplierId = dest.supplierId() == null ? "" : dest.supplierId().trim();
            if (supplierId.isBlank()) {
                throw new IllegalStateException(
                        "RazorpayX supplierId for beneficiary " + fp + " is mandatory (failing closed)");
            }
            String fundAccountId = dest.fundAccountId() == null ? "" : dest.fundAccountId().trim();
            if (!fundAccountId.startsWith("fa_") || fundAccountId.length() <= 3) {
                throw new IllegalStateException(
                        "RazorpayX fundAccountId for beneficiary " + fp + " must start with 'fa_'");
            }
            String mode = dest.mode() == null ? "" : dest.mode().trim().toUpperCase(Locale.ROOT);
            if (!ALLOWED_MODES.contains(mode)) {
                throw new IllegalStateException(
                        "RazorpayX mode for beneficiary " + fp + " must be one of " + ALLOWED_MODES);
            }
            String purpose = (dest.purpose() == null || dest.purpose().isBlank())
                    ? "payout"
                    : dest.purpose().trim();
            String status = (dest.status() == null || dest.status().isBlank())
                    ? "ACTIVE"
                    : dest.status().trim().toUpperCase(Locale.ROOT);
            if (!ALLOWED_STATUSES.contains(status)) {
                throw new IllegalStateException(
                        "RazorpayX status for beneficiary " + fp + " must be one of " + ALLOWED_STATUSES);
            }
            String activatesAt = dest.activatesAt() == null ? "" : dest.activatesAt().trim();
            if (!activatesAt.isBlank()) {
                Instant.parse(activatesAt); // validate ISO-8601 format at startup
            }
            normalized.put(fp, new BeneficiaryDestination(
                    supplierId, fundAccountId, mode, purpose, dest.verified(), status, activatesAt));
        }
        return Collections.unmodifiableMap(normalized);
    }

    private static String mapRazorpayStatus(String status) {
        if (status == null) {
            return "UNKNOWN";
        }
        return switch (status.trim().toLowerCase(Locale.ROOT)) {
            case "processed" -> "SUCCEEDED";
            case "rejected", "cancelled", "reversed" -> "FAILED";
            default -> "UNKNOWN";
        };
    }

    private static String encode(String value) {
        return URLEncoder.encode(value == null ? "" : value, StandardCharsets.UTF_8);
    }
}
