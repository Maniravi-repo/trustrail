package com.trustrail.gateway;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import jakarta.annotation.PostConstruct;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.lang.Nullable;
import org.springframework.stereotype.Component;

/**
 * Startup fail-closed guard enforcing production security invariants:
 * - HTTPS-only cloud communication
 * - Inbound mTLS client authentication (server.ssl.client-auth=need)
 * - Outbound mTLS enabled with valid client keystore and CA truststore
 * - Automatic outbox scheduler enabled
 * - PostgreSQL durable HA ledger (no file mode)
 * - Non-mock, non-simulated production FinanceConnector bean
 * - Non-ephemeral signing provider (and hardware-backed HSM/KMS when required)
 * - Mandatory cloud consumption/confirmation sync
 * - Separate auth tokens for execution and revocation endpoints
 * - Bounded revocation heartbeat staleness window
 */
@Component
public class GatewayProductionConfigValidator {

    private final boolean productionMode;
    private final String ledgerMode;
    private final boolean allowEphemeralFileLedger;
    private final boolean allowEphemeralSigningKey;
    private final boolean requireCloudSync;
    private final String cloudBaseUrl;
    private final String cloudOAuthTokenUrl;
    private final String cloudOAuthClientId;
    private final String cloudOAuthClientSecret;
    private final String cloudPublicKey;
    private final String cloudPublicKeysJson;
    private final String expectedIssuer;
    private final String expectedTenantId;
    private final String authToken;
    private final String revocationAuthToken;
    private final long maxRevocationStalenessSeconds;
    private final String sslClientAuth;
    private final boolean sslEnabled;
    private final boolean outboxSchedulerEnabled;
    private final boolean outboundMtlsEnabled;
    private final String mtlsKeyStorePath;
    private final String mtlsKeyStorePassword;
    private final String mtlsTrustStorePath;
    private final String mtlsTrustStorePassword;
    private final MtlsSslContextFactory mtlsSslContextFactory;
    private final String financeConnectorMode;
    private final FinanceConnector financeConnector;
    private final String signingProviderType;
    private final boolean requireHardwareBackedSigning;
    private final GatewaySigningProvider signingProvider;

    public GatewayProductionConfigValidator(
            boolean productionMode,
            String ledgerMode,
            boolean allowEphemeralFileLedger,
            boolean allowEphemeralSigningKey,
            boolean requireCloudSync,
            String cloudBaseUrl,
            String cloudPublicKey,
            String expectedIssuer,
            String expectedTenantId,
            String authToken,
            String revocationAuthToken,
            long maxRevocationStalenessSeconds,
            String sslClientAuth,
            boolean sslEnabled,
            boolean outboxSchedulerEnabled,
            boolean outboundMtlsEnabled,
            String mtlsKeyStorePath,
            String mtlsKeyStorePassword,
            String mtlsTrustStorePath,
            String mtlsTrustStorePassword,
            @Nullable MtlsSslContextFactory mtlsSslContextFactory,
            String financeConnectorMode,
            @Nullable FinanceConnector financeConnector,
            String signingProviderType,
            boolean requireHardwareBackedSigning,
            @Nullable GatewaySigningProvider signingProvider) {
        this(productionMode, ledgerMode, allowEphemeralFileLedger, allowEphemeralSigningKey,
                requireCloudSync, cloudBaseUrl,
                "https://auth.trustrail.example/token", "gw-prod-client", "gw-prod-secret",
                cloudPublicKey, "", expectedIssuer, expectedTenantId, authToken, revocationAuthToken,
                maxRevocationStalenessSeconds, sslClientAuth, sslEnabled, outboxSchedulerEnabled,
                outboundMtlsEnabled, mtlsKeyStorePath, mtlsKeyStorePassword, mtlsTrustStorePath,
                mtlsTrustStorePassword, mtlsSslContextFactory, financeConnectorMode, financeConnector,
                signingProviderType, requireHardwareBackedSigning, signingProvider);
    }

    @Autowired
    public GatewayProductionConfigValidator(
            @Value("${trustrail.gateway.production-mode:false}") boolean productionMode,
            @Value("${trustrail.gateway.ledger-mode:file}") String ledgerMode,
            @Value("${trustrail.gateway.allow-ephemeral-file-ledger:false}") boolean allowEphemeralFileLedger,
            @Value("${trustrail.gateway.allow-ephemeral-signing-key:false}") boolean allowEphemeralSigningKey,
            @Value("${trustrail.gateway.require-cloud-sync:true}") boolean requireCloudSync,
            @Value("${trustrail.gateway.cloud-base-url:}") String cloudBaseUrl,
            @Value("${trustrail.gateway.cloud-oauth-token-url:}") String cloudOAuthTokenUrl,
            @Value("${trustrail.gateway.cloud-oauth-client-id:}") String cloudOAuthClientId,
            @Value("${trustrail.gateway.cloud-oauth-client-secret:}") String cloudOAuthClientSecret,
            @Value("${trustrail.gateway.cloud-public-key-x509-base64:}") String cloudPublicKey,
            @Value("${trustrail.gateway.cloud-public-keys-json:}") String cloudPublicKeysJson,
            @Value("${trustrail.gateway.expected-issuer:}") String expectedIssuer,
            @Value("${trustrail.gateway.expected-tenant-id:}") String expectedTenantId,
            @Value("${trustrail.gateway.auth-token:}") String authToken,
            @Value("${trustrail.gateway.revocation-auth-token:}") String revocationAuthToken,
            @Value("${trustrail.gateway.max-revocation-staleness-seconds:30}") long maxRevocationStalenessSeconds,
            @Value("${server.ssl.client-auth:none}") String sslClientAuth,
            @Value("${server.ssl.enabled:false}") boolean sslEnabled,
            @Value("${trustrail.gateway.outbox.scheduler-enabled:false}") boolean outboxSchedulerEnabled,
            @Value("${trustrail.gateway.mtls.enabled:false}") boolean outboundMtlsEnabled,
            @Value("${trustrail.gateway.mtls.key-store-path:}") String mtlsKeyStorePath,
            @Value("${trustrail.gateway.mtls.key-store-password:}") String mtlsKeyStorePassword,
            @Value("${trustrail.gateway.mtls.trust-store-path:}") String mtlsTrustStorePath,
            @Value("${trustrail.gateway.mtls.trust-store-password:}") String mtlsTrustStorePassword,
            @Nullable MtlsSslContextFactory mtlsSslContextFactory,
            @Value("${trustrail.gateway.finance-connector.mode:mock}") String financeConnectorMode,
            @Nullable FinanceConnector financeConnector,
            @Value("${trustrail.gateway.signing.provider:env}") String signingProviderType,
            @Value("${trustrail.gateway.signing.require-hardware-backed:false}") boolean requireHardwareBackedSigning,
            @Nullable GatewaySigningProvider signingProvider) {
        this.productionMode = productionMode;
        this.ledgerMode = ledgerMode;
        this.allowEphemeralFileLedger = allowEphemeralFileLedger;
        this.allowEphemeralSigningKey = allowEphemeralSigningKey;
        this.requireCloudSync = requireCloudSync;
        this.cloudBaseUrl = cloudBaseUrl;
        this.cloudOAuthTokenUrl = cloudOAuthTokenUrl;
        this.cloudOAuthClientId = cloudOAuthClientId;
        this.cloudOAuthClientSecret = cloudOAuthClientSecret;
        this.cloudPublicKey = cloudPublicKey;
        this.cloudPublicKeysJson = cloudPublicKeysJson;
        this.expectedIssuer = expectedIssuer;
        this.expectedTenantId = expectedTenantId;
        this.authToken = authToken;
        this.revocationAuthToken = revocationAuthToken;
        this.maxRevocationStalenessSeconds = maxRevocationStalenessSeconds;
        this.sslClientAuth = sslClientAuth;
        this.sslEnabled = sslEnabled;
        this.outboxSchedulerEnabled = outboxSchedulerEnabled;
        this.outboundMtlsEnabled = outboundMtlsEnabled;
        this.mtlsKeyStorePath = mtlsKeyStorePath;
        this.mtlsKeyStorePassword = mtlsKeyStorePassword;
        this.mtlsTrustStorePath = mtlsTrustStorePath;
        this.mtlsTrustStorePassword = mtlsTrustStorePassword;
        this.mtlsSslContextFactory = mtlsSslContextFactory;
        this.financeConnectorMode = financeConnectorMode;
        this.financeConnector = financeConnector;
        this.signingProviderType = signingProviderType;
        this.requireHardwareBackedSigning = requireHardwareBackedSigning;
        this.signingProvider = signingProvider;
    }

    @PostConstruct
    public void validate() {
        if (!productionMode) {
            return;
        }
        List<String> violations = collectViolations();
        if (!violations.isEmpty()) {
            throw new IllegalStateException(
                    "Production gateway configuration rejected (failing closed): " + String.join("; ", violations));
        }
    }

    public List<String> collectViolations() {
        List<String> v = new ArrayList<>();
        if (!"postgres".equalsIgnoreCase(ledgerMode)) {
            v.add("trustrail.gateway.ledger-mode must be 'postgres' in production");
        }
        if (allowEphemeralFileLedger) {
            v.add("allow-ephemeral-file-ledger must be false in production");
        }
        if (allowEphemeralSigningKey) {
            v.add("allow-ephemeral-signing-key must be false in production");
        }
        if (!requireCloudSync) {
            v.add("require-cloud-sync must be true in production");
        }
        if (!outboxSchedulerEnabled) {
            v.add("trustrail.gateway.outbox.scheduler-enabled must be true in production");
        }
        if (isBlank(financeConnectorMode) || "mock".equalsIgnoreCase(financeConnectorMode.trim())) {
            v.add("trustrail.gateway.finance-connector.mode must not be 'mock' in production");
        }
        if (financeConnector == null) {
            v.add("A production FinanceConnector bean is required in production");
        } else if (financeConnector instanceof MockFinanceConnector || financeConnector.isSimulated()) {
            v.add("MockFinanceConnector and simulated FinanceConnector implementations are rejected in production");
        }
        if (signingProvider == null) {
            v.add("A GatewaySigningProvider bean is required in production");
        } else {
            if (signingProvider.isEphemeral()
                    || isBlank(signingProvider.keyId())
                    || signingProvider.keyId().startsWith("gateway-ephemeral-")) {
                v.add("GatewaySigningProvider must not use an ephemeral signing key in production");
            }
            if (isBlank(signingProvider.publicKeyX509Base64())) {
                v.add("GatewaySigningProvider must expose a non-blank X.509 public key in production");
            } else if (!isBlank(cloudPublicKey)
                    && cloudPublicKey.trim().equals(signingProvider.publicKeyX509Base64().trim())) {
                v.add("Gateway co-signing key must differ from TrustRail Cloud decision signing key (dual-root separation)");
            }
            String normalizedProvider = signingProviderType == null ? "" : signingProviderType.trim();
            if ("env".equalsIgnoreCase(normalizedProvider)) {
                v.add("trustrail.gateway.signing.provider must not be 'env' in production (hardware-backed KMS/HSM mandatory)");
            }
            if (!signingProvider.isHardwareBacked()) {
                v.add("GatewaySigningProvider must be hardware-backed (HSM/KMS) in production"
                        + (requireHardwareBackedSigning ? " (require-hardware-backed=true)" : ""));
            }
        }
        if (cloudBaseUrl == null || !cloudBaseUrl.trim().toLowerCase(Locale.ROOT).startsWith("https://")) {
            v.add("cloud-base-url must use https:// in production");
        }
        if (isBlank(cloudOAuthTokenUrl) || !cloudOAuthTokenUrl.trim().toLowerCase(Locale.ROOT).startsWith("https://")
                || isBlank(cloudOAuthClientId) || isBlank(cloudOAuthClientSecret)) {
            v.add("OAuth2 client_credentials (https cloud-oauth-token-url, cloud-oauth-client-id, cloud-oauth-client-secret) are required in production (static bearer tokens are disallowed)");
        }
        if (!sslEnabled || !"need".equalsIgnoreCase(sslClientAuth)) {
            v.add("inbound mTLS is required in production (server.ssl.enabled=true and server.ssl.client-auth=need)");
        }
        if (!outboundMtlsEnabled) {
            v.add("trustrail.gateway.mtls.enabled must be true in production");
        } else {
            boolean hasPathsAndPasswords = true;
            if (isBlank(mtlsKeyStorePath) || isBlank(mtlsKeyStorePassword)) {
                v.add("trustrail.gateway.mtls.key-store-path and key-store-password must be configured in production");
                hasPathsAndPasswords = false;
            }
            if (isBlank(mtlsTrustStorePath) || isBlank(mtlsTrustStorePassword)) {
                v.add("trustrail.gateway.mtls.trust-store-path and trust-store-password must be configured in production");
                hasPathsAndPasswords = false;
            }
            if (hasPathsAndPasswords) {
                try {
                    if (mtlsSslContextFactory != null && mtlsSslContextFactory.isEnabled()) {
                        mtlsSslContextFactory.reload();
                    } else {
                        new MtlsSslContextFactory(
                                true,
                                mtlsKeyStorePath,
                                mtlsKeyStorePassword,
                                mtlsTrustStorePath,
                                mtlsTrustStorePassword);
                    }
                } catch (IllegalStateException exception) {
                    v.add("outbound mTLS stores invalid in production: " + exception.getMessage());
                }
            }
        }
        if (isBlank(cloudPublicKey) && isBlank(cloudPublicKeysJson)) {
            v.add("cloud-public-key-x509-base64 or cloud-public-keys-json must be pinned in production");
        }
        if (isBlank(expectedIssuer) || isBlank(expectedTenantId)) {
            v.add("expected-issuer and expected-tenant-id must be pinned in production");
        }
        if (isBlank(authToken) || isBlank(revocationAuthToken)) {
            v.add("auth-token and revocation-auth-token must both be configured in production");
        } else if (authToken.equals(revocationAuthToken)) {
            v.add("revocation-auth-token must differ from execution auth-token (privilege separation)");
        }
        if (maxRevocationStalenessSeconds <= 0 || maxRevocationStalenessSeconds > 60) {
            v.add("max-revocation-staleness-seconds must be between 1 and 60 in production");
        }
        return v;
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
