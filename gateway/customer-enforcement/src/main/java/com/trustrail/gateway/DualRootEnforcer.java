package com.trustrail.gateway;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

/**
 * Dual-root enforcement coordinator.
 * Even if TrustRail Cloud's signing key is completely compromised, this service
 * independently enforces: pinned cloud signature, audience, expiry, local epoch
 * floors, local max single payment, local daily ceiling, and atomic one-time jti.
 */
@Service
public class DualRootEnforcer {

    private final GatewaySigner localSigner;
    private final ExecutionLedger ledger;
    private final MockFinanceConnector connector;
    private final ObjectMapper objectMapper;
    private final String gatewayId;
    private final String cloudPublicKeyX509Base64;
    private final BigDecimal maxSinglePayment;
    private final BigDecimal dailyCeiling;
    private final String ceilingCurrency;
    private final long maxTokenTtlSeconds;

    public DualRootEnforcer(
            GatewaySigner localSigner,
            ExecutionLedger ledger,
            MockFinanceConnector connector,
            ObjectMapper objectMapper,
            @Value("${trustrail.gateway.id:trustrail-local-integration}") String gatewayId,
            @Value("${trustrail.gateway.cloud-public-key-x509-base64:}") String cloudPublicKeyX509Base64,
            @Value("${trustrail.gateway.max-single-payment:5000.00}") BigDecimal maxSinglePayment,
            @Value("${trustrail.gateway.daily-ceiling:25000.00}") BigDecimal dailyCeiling,
            @Value("${trustrail.gateway.ceiling-currency:USD}") String ceilingCurrency,
            @Value("${trustrail.gateway.max-token-ttl-seconds:300}") long maxTokenTtlSeconds) {
        this.localSigner = localSigner;
        this.ledger = ledger;
        this.connector = connector;
        this.objectMapper = objectMapper;
        this.gatewayId = gatewayId;
        this.cloudPublicKeyX509Base64 = cloudPublicKeyX509Base64;
        this.maxSinglePayment = maxSinglePayment;
        this.dailyCeiling = dailyCeiling;
        this.ceilingCurrency = ceilingCurrency;
        this.maxTokenTtlSeconds = maxTokenTtlSeconds;
    }

    public GatewayModels.LedgerEntry verifyAndExecute(GatewayModels.ExecutePaymentRequest request) {
        if (request == null || request.authorizationToken() == null || request.authorizationToken().isBlank()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Missing TrustRail authorization token");
        }
        if (cloudPublicKeyX509Base64 == null || cloudPublicKeyX509Base64.isBlank()) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,
                    "Gateway cloud public key is not configured (failing closed)");
        }
        if (request.currency() == null || !ceilingCurrency.equals(request.currency())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                    "Payment currency does not match customer-enforced ceiling currency");
        }
        if (request.amount() == null || request.amount().compareTo(BigDecimal.ZERO) <= 0) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "Amount must be positive");
        }
        if (request.amount().compareTo(maxSinglePayment) > 0) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                    "Amount exceeds customer-enforced single payment ceiling");
        }

        JsonNode claims = verifyCloudToken(request.authorizationToken());
        String issuer = requireNonBlankClaim(claims, "iss");
        String audience = requireNonBlankClaim(claims, "aud");
        String tenantId = requireNonBlankClaim(claims, "tenant_id");
        String mandateId = requireNonBlankClaim(claims, "mandate_id");
        String transactionHash = requireNonBlankClaim(claims, "transaction_hash");
        String jti = requireNonBlankClaim(claims, "jti");
        if (issuer.isBlank() || !gatewayId.equals(audience)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Token audience does not match this gateway");
        }
        if (!transactionHash.equals(request.transactionHash())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Transaction hash mismatch");
        }

        if (!claims.path("iat").isIntegralNumber() || !claims.path("exp").isIntegralNumber()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Token missing integral iat/exp");
        }
        long nowEpoch = Instant.now().getEpochSecond();
        long iat = claims.path("iat").asLong();
        long exp = claims.path("exp").asLong();
        if (exp <= nowEpoch || iat <= 0 || iat > nowEpoch + 5 || exp <= iat || exp - iat > maxTokenTtlSeconds) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Authorization token expired, future-dated, or TTL exceeded");
        }

        if (!claims.path("tenant_epoch").isIntegralNumber() || !claims.path("mandate_epoch").isIntegralNumber()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Token missing required revocation epoch claims");
        }
        long tokenTenantEpoch = claims.path("tenant_epoch").asLong();
        long tokenMandateEpoch = claims.path("mandate_epoch").asLong();
        if (tokenTenantEpoch < ledger.tenantEpochFloor(tenantId)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Stale tenant revocation epoch");
        }
        if (tokenMandateEpoch < ledger.mandateEpochFloor(mandateId)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Stale mandate revocation epoch");
        }

        String coSignInput = "TRUSTRAIL:CEA:V1:" + jti + ":" + transactionHash + ":"
                + request.amount().stripTrailingZeros().toPlainString() + ":" + request.currency();
        String localCoSignature = localSigner.sign(coSignInput.getBytes(StandardCharsets.UTF_8));

        Instant now = Instant.now();
        GatewayModels.LedgerEntry reservation = new GatewayModels.LedgerEntry(
                jti, tenantId, mandateId, transactionHash, request.amount(), request.currency(),
                "PENDING-" + UUID.randomUUID().toString().substring(0, 8),
                "CONSUMED", localCoSignature, localSigner.keyId(), now, now);

        boolean reserved;
        try {
            reserved = ledger.tryReserve(reservation, dailyCeiling, now);
        } catch (IllegalStateException ceilingExceeded) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, ceilingExceeded.getMessage());
        }
        if (!reserved) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Authorization receipt jti already consumed");
        }

        GatewayModels.ExecutionOutcome outcome = connector.execute(
                jti, request.amount(), request.currency(), request.simulationMode());
        return ledger.updateOutcome(jti, outcome.status(), outcome.executionReference());
    }

    public GatewayModels.LedgerEntry reconcile(String jti) {
        GatewayModels.LedgerEntry existing = ledger.find(jti)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Execution not found"));
        if (!"UNKNOWN".equals(existing.status())) {
            return existing;
        }
        String confirmed = connector.queryStatus(existing.executionReference());
        if ("UNKNOWN".equals(confirmed)) {
            return existing;
        }
        return ledger.updateOutcome(jti, confirmed, existing.executionReference());
    }

    public void applyRevocation(GatewayModels.RevocationUpdateRequest request) {
        ledger.advanceEpochs(request.tenantId(), request.tenantEpoch(), request.mandateId(), request.mandateEpoch());
    }

    public GatewayModels.GatewayStatusResponse status() {
        return new GatewayModels.GatewayStatusResponse(
                gatewayId, localSigner.keyId(), maxSinglePayment, dailyCeiling,
                ledger.allTenantEpochs(), ledger.allMandateEpochs());
    }

    private JsonNode verifyCloudToken(String compactJwt) {
        try {
            String[] parts = compactJwt.split("\\.", -1);
            if (parts.length != 3 || parts[0].isBlank() || parts[1].isBlank() || parts[2].isBlank()) {
                throw new IllegalArgumentException("Malformed JWT");
            }
            JsonNode header = objectMapper.readTree(Base64.getUrlDecoder().decode(parts[0]));
            if (!"EdDSA".equals(header.path("alg").asText()) || !"JWT".equals(header.path("typ").asText())) {
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Cloud token header must be EdDSA JWT");
            }
            byte[] signingInput = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII);
            if (!GatewaySigner.verifyEd25519(cloudPublicKeyX509Base64, signingInput, parts[2])) {
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid cloud token signature");
            }
            return objectMapper.readTree(Base64.getUrlDecoder().decode(parts[1]));
        } catch (ResponseStatusException exception) {
            throw exception;
        } catch (Exception exception) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Cloud token verification failed");
        }
    }

    private static String requireNonBlankClaim(JsonNode claims, String field) {
        JsonNode node = claims.path(field);
        if (!node.isTextual() || node.asText().isBlank()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Token missing required claim: " + field);
        }
        return node.asText();
    }
}
