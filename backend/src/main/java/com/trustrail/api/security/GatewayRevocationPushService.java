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

import javax.net.ssl.SSLContext;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.trustrail.api.authorization.DecisionSigner;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * Authenticated HTTPS/mTLS push of tenant/mandate revocation epoch bumps to
 * active registered customer gateways (F-10). Enforces SSRF validation,
 * disables HTTP redirects, checks peer certificate revocation, and pins peer
 * certificate SAN/CN to {@code gatewayId} during the TLS handshake.
 */
@Service
public class GatewayRevocationPushService {

    private static final Logger LOGGER = LoggerFactory.getLogger(GatewayRevocationPushService.class);
    private static final Duration TIMEOUT = Duration.ofSeconds(3);

    private final JdbcTemplate jdbcTemplate;
    private final ObjectMapper objectMapper;
    private final String gatewayAuthToken;
    private final RevocationMtlsSslContextFactory mtlsFactory;
    private final EndpointSecurityValidator endpointValidator;
    private volatile HttpClient defaultHttpClient;
    private volatile SSLContext activeSslContext;

    public GatewayRevocationPushService(
            JdbcTemplate jdbcTemplate,
            ObjectMapper objectMapper,
            String gatewayAuthToken) {
        this(jdbcTemplate, objectMapper, gatewayAuthToken, null, false,
                new EndpointSecurityValidator(true, ""));
    }

    public GatewayRevocationPushService(
            JdbcTemplate jdbcTemplate,
            ObjectMapper objectMapper,
            String gatewayAuthToken,
            RevocationMtlsSslContextFactory mtlsFactory,
            boolean requireMtls) {
        this(jdbcTemplate, objectMapper, gatewayAuthToken, mtlsFactory, requireMtls,
                new EndpointSecurityValidator(true, ""));
    }

    @Autowired
    public GatewayRevocationPushService(
            JdbcTemplate jdbcTemplate,
            ObjectMapper objectMapper,
            @Value("${trustrail.gateway.push-auth-token:}") String gatewayAuthToken,
            RevocationMtlsSslContextFactory mtlsFactory,
            @Value("${trustrail.gateway.push-mtls.required:false}") boolean requireMtls,
            EndpointSecurityValidator endpointValidator) {
        this.jdbcTemplate = jdbcTemplate;
        this.objectMapper = objectMapper;
        this.gatewayAuthToken = gatewayAuthToken == null ? "" : gatewayAuthToken;
        this.mtlsFactory = mtlsFactory;
        this.endpointValidator = endpointValidator == null
                ? new EndpointSecurityValidator(false, "")
                : endpointValidator;
        if (requireMtls && (mtlsFactory == null || !mtlsFactory.isEnabled())) {
            throw new IllegalStateException(
                    "Outbound mTLS is required for gateway revocation pushes (failing closed)");
        }
        if (!this.gatewayAuthToken.isBlank() && (mtlsFactory == null || !mtlsFactory.isEnabled())) {
            LOGGER.warn("Gateway revocation push token is configured without outbound mTLS; "
                    + "enable trustrail.gateway.push-mtls.enabled=true in production");
        }
        SSLContext ctx = mtlsFactory == null ? null : mtlsFactory.currentContext();
        this.activeSslContext = ctx;
        this.defaultHttpClient = buildClient(ctx);
    }

    private HttpClient clientForGateway(String gatewayId) {
        if (mtlsFactory != null && mtlsFactory.isEnabled()) {
            if (mtlsFactory.isRequirePeerIdentityBinding()) {
                return buildClient(mtlsFactory.contextForGateway(gatewayId));
            }
            SSLContext latest = mtlsFactory.currentContext();
            if (latest != activeSslContext) {
                synchronized (this) {
                    if (latest != activeSslContext) {
                        activeSslContext = latest;
                        defaultHttpClient = buildClient(latest);
                    }
                }
            }
        }
        return defaultHttpClient;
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

    /**
     * Pushes a signed-context revocation heartbeat carrying the tenant's current
     * {@code revocation_epoch} so active customer gateways refresh their staleness
     * clock even during idle periods with no new lock/revoke events (N-01).
     */
    public int pushHeartbeat(UUID tenantId) {
        if (gatewayAuthToken.isBlank() || jdbcTemplate == null) {
            return 0;
        }
        Long tenantEpoch = jdbcTemplate.queryForObject(
                "SELECT revocation_epoch FROM tenants WHERE id = ?",
                Long.class, tenantId);
        long epoch = tenantEpoch == null || tenantEpoch <= 0 ? 1L : tenantEpoch;
        return pushRevocation(tenantId, epoch, null, 0L);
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
            if (baseUrl == null || baseUrl.isBlank() || gatewayId == null || gatewayId.isBlank()) {
                return false;
            }
            URI validatedBase = endpointValidator.validateAndNormalize(baseUrl);
            URI uri = URI.create(validatedBase.toString().replaceAll("/+$", "") + "/gateway/v1/revocations");
            String json = objectMapper.writeValueAsString(Map.of(
                    "gatewayId", gatewayId.trim(),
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
            HttpResponse<Void> response = clientForGateway(gatewayId.trim())
                    .send(request, HttpResponse.BodyHandlers.discarding());
            return response.statusCode() >= 200 && response.statusCode() < 300;
        } catch (IllegalArgumentException exception) {
            LOGGER.warn("Gateway revocation push rejected endpoint {}: {}", baseUrl, exception.getMessage());
            return false;
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            LOGGER.warn("Gateway revocation push interrupted for {}", baseUrl);
            return false;
        } catch (Exception exception) {
            LOGGER.warn("Gateway revocation push failed for {}: {}", baseUrl, exception.getMessage());
            return false;
        }
    }

    public record DeliveryResult(boolean acknowledged, String error) { }

    public static String canonicalBeneficiaryUpdateInput(
            String gatewayId, String tenantId, String supplierId, String bankAccountId,
            String accountFingerprint, int accountVersion, String status,
            long activatesAtEpochSeconds, long updatedAtEpochSeconds) {
        return "TRUSTRAIL:BENEFICIARY:V1:" + gatewayId + ":" + tenantId + ":" + supplierId + ":"
                + bankAccountId + ":" + accountFingerprint + ":" + accountVersion + ":"
                + status + ":" + activatesAtEpochSeconds + ":" + updatedAtEpochSeconds;
    }

    public int pushBeneficiaryUpdate(
            UUID tenantId, UUID supplierId, UUID bankAccountId,
            String accountFingerprint, int accountVersion, String status,
            long activatesAtEpochSeconds, java.time.Instant updatedAt, DecisionSigner signer) {
        if (gatewayAuthToken.isBlank() || signer == null || jdbcTemplate == null) {
            return 0;
        }
        List<Map<String, Object>> gateways = jdbcTemplate.queryForList("""
                SELECT gateway_id, endpoint_url
                FROM gateway_instances
                WHERE tenant_id = ? AND status = 'ACTIVE' AND endpoint_url IS NOT NULL
                """, tenantId);
        int pushed = 0;
        long epochSeconds = updatedAt == null ? java.time.Instant.now().getEpochSecond() : updatedAt.getEpochSecond();
        for (Map<String, Object> gw : gateways) {
            String gatewayId = String.valueOf(gw.get("gateway_id"));
            String endpoint = String.valueOf(gw.get("endpoint_url")).trim().replaceAll("/+$", "");
            if (deliverBeneficiaryUpdate(endpoint, gatewayId, tenantId.toString(), supplierId.toString(),
                    bankAccountId.toString(), accountFingerprint, accountVersion, status,
                    activatesAtEpochSeconds, epochSeconds, signer)) {
                pushed++;
            }
        }
        return pushed;
    }

    boolean deliverBeneficiaryUpdate(
            String baseUrl, String gatewayId, String tenantId, String supplierId,
            String bankAccountId, String accountFingerprint, int accountVersion,
            String status, long activatesAtEpochSeconds, long updatedAtEpochSeconds, DecisionSigner signer) {
        return deliverBeneficiaryUpdateDetailed(
                baseUrl, gatewayId, tenantId, supplierId, bankAccountId,
                accountFingerprint, accountVersion, status, activatesAtEpochSeconds,
                updatedAtEpochSeconds, signer).acknowledged();
    }

    public DeliveryResult deliverBeneficiaryUpdateDetailed(
            String baseUrl, String gatewayId, String tenantId, String supplierId,
            String bankAccountId, String accountFingerprint, int accountVersion,
            String status, long activatesAtEpochSeconds, long updatedAtEpochSeconds, DecisionSigner signer) {
        try {
            if (gatewayAuthToken.isBlank()) {
                return new DeliveryResult(false, "Gateway push auth token is not configured");
            }
            if (baseUrl == null || baseUrl.isBlank() || gatewayId == null || gatewayId.isBlank() || signer == null) {
                return new DeliveryResult(false, "Missing endpoint, gatewayId, or signer");
            }
            String trimmedGw = gatewayId.trim();
            String canonical = canonicalBeneficiaryUpdateInput(
                    trimmedGw, tenantId, supplierId, bankAccountId,
                    accountFingerprint, accountVersion, status, activatesAtEpochSeconds, updatedAtEpochSeconds);
            String signature = signer.sign(canonical.getBytes(StandardCharsets.UTF_8));
            URI validatedBase = endpointValidator.validateAndNormalize(baseUrl);
            URI uri = URI.create(validatedBase.toString().replaceAll("/+$", "") + "/gateway/v1/beneficiaries");
            Map<String, Object> payload = new java.util.LinkedHashMap<>();
            payload.put("gatewayId", trimmedGw);
            payload.put("tenantId", tenantId);
            payload.put("supplierId", supplierId);
            payload.put("bankAccountId", bankAccountId);
            payload.put("accountFingerprint", accountFingerprint);
            payload.put("accountVersion", accountVersion);
            payload.put("status", status);
            payload.put("activatesAtEpochSeconds", activatesAtEpochSeconds);
            payload.put("updatedAtEpochSeconds", updatedAtEpochSeconds);
            payload.put("keyId", signer.keyId());
            payload.put("signature", signature);
            String json = objectMapper.writeValueAsString(payload);
            HttpRequest request = HttpRequest.newBuilder(uri)
                    .timeout(TIMEOUT)
                    .header("Content-Type", "application/json")
                    .header("X-Revocation-Auth", gatewayAuthToken)
                    .POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8))
                    .build();
            HttpResponse<String> response = clientForGateway(trimmedGw)
                    .send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            int code = response.statusCode();
            if (code < 200 || code >= 300) {
                return new DeliveryResult(false, "Gateway returned HTTP " + code);
            }
            return verifyExplicitAck(response.body(), trimmedGw, tenantId, supplierId,
                    bankAccountId, accountFingerprint, accountVersion, status, activatesAtEpochSeconds);
        } catch (IllegalArgumentException exception) {
            LOGGER.warn("Gateway beneficiary push rejected endpoint {}: {}", baseUrl, exception.getMessage());
            return new DeliveryResult(false, exception.getMessage());
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            LOGGER.warn("Gateway beneficiary push interrupted for {}", baseUrl);
            return new DeliveryResult(false, "Interrupted awaiting gateway acknowledgment");
        } catch (Exception exception) {
            LOGGER.warn("Gateway beneficiary push failed for {}: {}", baseUrl, exception.getMessage());
            return new DeliveryResult(false, exception.getMessage());
        }
    }

    private DeliveryResult verifyExplicitAck(
            String body, String gatewayId, String tenantId, String supplierId,
            String bankAccountId, String accountFingerprint, int accountVersion,
            String status, long activatesAtEpochSeconds) {
        if (body == null || body.isBlank()) {
            return new DeliveryResult(false, "Missing explicit gateway acknowledgment body");
        }
        try {
            com.fasterxml.jackson.databind.JsonNode ack = objectMapper.readTree(body);
            boolean ok = ack.path("acknowledged").asBoolean(false)
                    && gatewayId.equals(ack.path("gatewayId").asText(""))
                    && tenantId.equals(ack.path("tenantId").asText(""))
                    && supplierId.equals(ack.path("supplierId").asText(""))
                    && bankAccountId.equals(ack.path("bankAccountId").asText(""))
                    && accountFingerprint.equals(ack.path("accountFingerprint").asText(""))
                    && ack.path("accountVersion").asInt(-1) == accountVersion
                    && status.equals(ack.path("status").asText(""))
                    && ack.path("activatesAtEpochSeconds").asLong(-1L) == activatesAtEpochSeconds;
            return ok
                    ? new DeliveryResult(true, null)
                    : new DeliveryResult(false, "Gateway acknowledgment did not match beneficiary update payload");
        } catch (Exception exception) {
            return new DeliveryResult(false, "Malformed gateway acknowledgment JSON");
        }
    }
}
