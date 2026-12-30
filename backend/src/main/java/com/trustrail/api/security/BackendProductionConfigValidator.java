package com.trustrail.api.security;

import java.util.ArrayList;
import java.util.List;

import com.trustrail.api.authorization.DecisionSigner;
import com.trustrail.api.authorization.TenantDecisionSignerResolver;
import jakarta.annotation.PostConstruct;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.lang.Nullable;
import org.springframework.stereotype.Component;

/**
 * Fail-closed startup guard for TrustRail Cloud API when
 * {@code trustrail.production-mode=true}. Enforces:
 * - Outbound revocation push mTLS enabled AND required
 * - Valid non-expired PKCS#12 client keystore (with private key) and CA truststore
 * - Non-blank dedicated revocation push auth token
 * - Non-ephemeral decision signing key (and hardware-backed when required)
 */
@Component
public class BackendProductionConfigValidator {

    private final boolean productionMode;
    private final String pushAuthToken;
    private final boolean pushMtlsEnabled;
    private final boolean pushMtlsRequired;
    private final String keyStorePath;
    private final String keyStorePassword;
    private final String trustStorePath;
    private final String trustStorePassword;
    private final String signingKeyId;
    private final String signingProviderType;
    private final boolean requireHardwareBackedSigner;
    private final boolean requireTenantIsolatedKeys;
    private final boolean allowSharedKeyInProduction;
    private final boolean allowPrivateEndpoints;
    private final boolean requirePeerIdentityBinding;
    private final boolean beneficiarySyncSchedulerEnabled;
    private final boolean revocationHeartbeatSchedulerEnabled;
    private final boolean alertsSchedulerEnabled;
    private final String alertsEncryptionKeyBase64;
    private final String alertsWebhookUrl;
    private final String alertsWebhookSecret;
    private final RevocationMtlsSslContextFactory mtlsFactory;
    private final DecisionSigner decisionSigner;
    private final TenantDecisionSignerResolver signerResolver;

    public BackendProductionConfigValidator(
            boolean productionMode,
            String pushAuthToken,
            boolean pushMtlsEnabled,
            boolean pushMtlsRequired,
            String keyStorePath,
            String keyStorePassword,
            String trustStorePath,
            String trustStorePassword,
            String signingKeyId,
            boolean requireHardwareBackedSigner,
            @Nullable RevocationMtlsSslContextFactory mtlsFactory,
            @Nullable DecisionSigner decisionSigner) {
        this(productionMode, pushAuthToken, pushMtlsEnabled, pushMtlsRequired,
                keyStorePath, keyStorePassword, trustStorePath, trustStorePassword,
                signingKeyId, "env", requireHardwareBackedSigner, true, false,
                false, true, true, true, true,
                java.util.Base64.getEncoder().encodeToString(new byte[32]), "", "",
                mtlsFactory, decisionSigner, null);
    }

    public BackendProductionConfigValidator(
            boolean productionMode,
            String pushAuthToken,
            boolean pushMtlsEnabled,
            boolean pushMtlsRequired,
            String keyStorePath,
            String keyStorePassword,
            String trustStorePath,
            String trustStorePassword,
            String signingKeyId,
            String signingProviderType,
            boolean requireHardwareBackedSigner,
            boolean allowPrivateEndpoints,
            boolean requirePeerIdentityBinding,
            @Nullable RevocationMtlsSslContextFactory mtlsFactory,
            @Nullable DecisionSigner decisionSigner) {
        this(productionMode, pushAuthToken, pushMtlsEnabled, pushMtlsRequired,
                keyStorePath, keyStorePassword, trustStorePath, trustStorePassword,
                signingKeyId, signingProviderType, requireHardwareBackedSigner,
                false, true, allowPrivateEndpoints, requirePeerIdentityBinding, true, true, true,
                java.util.Base64.getEncoder().encodeToString(new byte[32]), "", "",
                mtlsFactory, decisionSigner, null);
    }

    @Autowired
    public BackendProductionConfigValidator(
            @Value("${trustrail.production-mode:false}") boolean productionMode,
            @Value("${trustrail.gateway.push-auth-token:}") String pushAuthToken,
            @Value("${trustrail.gateway.push-mtls.enabled:false}") boolean pushMtlsEnabled,
            @Value("${trustrail.gateway.push-mtls.required:false}") boolean pushMtlsRequired,
            @Value("${trustrail.gateway.push-mtls.key-store-path:}") String keyStorePath,
            @Value("${trustrail.gateway.push-mtls.key-store-password:}") String keyStorePassword,
            @Value("${trustrail.gateway.push-mtls.trust-store-path:}") String trustStorePath,
            @Value("${trustrail.gateway.push-mtls.trust-store-password:}") String trustStorePassword,
            @Value("${trustrail.authorization.signing-key-id:}") String signingKeyId,
            @Value("${trustrail.authorization.signing.provider:env}") String signingProviderType,
            @Value("${trustrail.authorization.require-hardware-backed-signer:false}") boolean requireHardwareBackedSigner,
            @Value("${trustrail.authorization.signing.require-tenant-isolated-keys:false}") boolean requireTenantIsolatedKeys,
            @Value("${trustrail.authorization.signing.allow-shared-key-in-production:false}") boolean allowSharedKeyInProduction,
            @Value("${trustrail.gateway.egress.allow-private-endpoints:false}") boolean allowPrivateEndpoints,
            @Value("${trustrail.gateway.push-mtls.require-peer-identity-binding:false}") boolean requirePeerIdentityBinding,
            @Value("${trustrail.gateway.beneficiary-sync.scheduler-enabled:false}") boolean beneficiarySyncSchedulerEnabled,
            @Value("${trustrail.gateway.revocation-heartbeat.scheduler-enabled:false}") boolean revocationHeartbeatSchedulerEnabled,
            @Value("${trustrail.alerts.scheduler-enabled:false}") boolean alertsSchedulerEnabled,
            @Value("${trustrail.alerts.secret-encryption-key-base64:}") String alertsEncryptionKeyBase64,
            @Value("${trustrail.alerts.webhook-url:}") String alertsWebhookUrl,
            @Value("${trustrail.alerts.webhook-secret:}") String alertsWebhookSecret,
            @Nullable RevocationMtlsSslContextFactory mtlsFactory,
            @Nullable DecisionSigner decisionSigner,
            @Nullable TenantDecisionSignerResolver signerResolver) {
        this.productionMode = productionMode;
        this.pushAuthToken = pushAuthToken;
        this.pushMtlsEnabled = pushMtlsEnabled;
        this.pushMtlsRequired = pushMtlsRequired;
        this.keyStorePath = keyStorePath;
        this.keyStorePassword = keyStorePassword;
        this.trustStorePath = trustStorePath;
        this.trustStorePassword = trustStorePassword;
        this.signingKeyId = signingKeyId;
        this.signingProviderType = signingProviderType;
        this.requireHardwareBackedSigner = requireHardwareBackedSigner;
        this.requireTenantIsolatedKeys = requireTenantIsolatedKeys;
        this.allowSharedKeyInProduction = allowSharedKeyInProduction;
        this.allowPrivateEndpoints = allowPrivateEndpoints;
        this.requirePeerIdentityBinding = requirePeerIdentityBinding;
        this.beneficiarySyncSchedulerEnabled = beneficiarySyncSchedulerEnabled;
        this.revocationHeartbeatSchedulerEnabled = revocationHeartbeatSchedulerEnabled;
        this.alertsSchedulerEnabled = alertsSchedulerEnabled;
        this.alertsEncryptionKeyBase64 = alertsEncryptionKeyBase64;
        this.alertsWebhookUrl = alertsWebhookUrl;
        this.alertsWebhookSecret = alertsWebhookSecret;
        this.mtlsFactory = mtlsFactory;
        this.decisionSigner = decisionSigner;
        this.signerResolver = signerResolver;
    }

    @PostConstruct
    public void validate() {
        if (!productionMode) {
            return;
        }
        List<String> violations = collectViolations();
        if (!violations.isEmpty()) {
            throw new IllegalStateException(
                    "Production backend configuration rejected (failing closed): " + String.join("; ", violations));
        }
    }

    public List<String> collectViolations() {
        List<String> v = new ArrayList<>();
        if (isBlank(pushAuthToken)) {
            v.add("trustrail.gateway.push-auth-token must be configured in production");
        }
        if (!pushMtlsEnabled) {
            v.add("trustrail.gateway.push-mtls.enabled must be true in production");
        }
        if (!pushMtlsRequired) {
            v.add("trustrail.gateway.push-mtls.required must be true in production");
        }
        if (allowPrivateEndpoints) {
            v.add("trustrail.gateway.egress.allow-private-endpoints must be false in production");
        }
        if (!requirePeerIdentityBinding) {
            v.add("trustrail.gateway.push-mtls.require-peer-identity-binding must be true in production");
        }
        if (!beneficiarySyncSchedulerEnabled) {
            v.add("trustrail.gateway.beneficiary-sync.scheduler-enabled must be true in production");
        }
        if (!revocationHeartbeatSchedulerEnabled) {
            v.add("trustrail.gateway.revocation-heartbeat.scheduler-enabled must be true in production");
        }
        if (!alertsSchedulerEnabled) {
            v.add("trustrail.alerts.scheduler-enabled must be true in production");
        }
        if (isBlank(alertsEncryptionKeyBase64)) {
            v.add("trustrail.alerts.secret-encryption-key-base64 (32-byte AES-256-GCM key) must be configured in production");
        } else {
            try {
                byte[] decoded = java.util.Base64.getDecoder().decode(alertsEncryptionKeyBase64.trim());
                if (decoded.length != 32) {
                    v.add("trustrail.alerts.secret-encryption-key-base64 must decode to exactly 32 bytes");
                }
            } catch (IllegalArgumentException exception) {
                v.add("trustrail.alerts.secret-encryption-key-base64 must be valid base64");
            }
        }
        if (!isBlank(alertsWebhookUrl)) {
            if (!alertsWebhookUrl.trim().toLowerCase(java.util.Locale.ROOT).startsWith("https://")) {
                v.add("trustrail.alerts.webhook-url must use https:// in production");
            }
            if (isBlank(alertsWebhookSecret)
                    || alertsWebhookSecret.trim().length() < SecurityAlertWebhookDispatcher.MIN_HMAC_SECRET_LENGTH) {
                v.add("trustrail.alerts.webhook-secret must be non-blank and at least "
                        + SecurityAlertWebhookDispatcher.MIN_HMAC_SECRET_LENGTH + " characters when webhook-url is set");
            }
        }
        if (pushMtlsEnabled) {
            boolean hasStores = true;
            if (isBlank(keyStorePath) || isBlank(keyStorePassword)) {
                v.add("trustrail.gateway.push-mtls.key-store-path and key-store-password must be configured in production");
                hasStores = false;
            }
            if (isBlank(trustStorePath) || isBlank(trustStorePassword)) {
                v.add("trustrail.gateway.push-mtls.trust-store-path and trust-store-password must be configured in production");
                hasStores = false;
            }
            if (hasStores) {
                try {
                    if (mtlsFactory != null && mtlsFactory.isEnabled()) {
                        mtlsFactory.reload();
                    } else {
                        new RevocationMtlsSslContextFactory(
                                true, keyStorePath, keyStorePassword, trustStorePath, trustStorePassword);
                    }
                } catch (IllegalStateException exception) {
                    v.add("revocation push mTLS stores invalid in production: " + exception.getMessage());
                }
            }
        }
        if (decisionSigner == null) {
            v.add("DecisionSigner bean must be configured in production");
        } else {
            if (decisionSigner.isEphemeral()) {
                v.add("decision signing key must not be ephemeral in production");
            }
            if (isBlank(decisionSigner.keyId())
                    || decisionSigner.keyId().startsWith("local-ephemeral-")
                    || (!isBlank(signingKeyId) && signingKeyId.startsWith("local-ephemeral-"))) {
                v.add("trustrail.authorization.signing-key-id must not use local-ephemeral-* in production");
            }
            if (isBlank(decisionSigner.publicKeyX509Base64())) {
                v.add("DecisionSigner must expose a valid X.509 public key in production");
            }
            String normalizedProvider = signingProviderType == null ? "" : signingProviderType.trim();
            if ("env".equalsIgnoreCase(normalizedProvider)) {
                v.add("trustrail.authorization.signing.provider must not be 'env' in production (hardware-backed KMS/HSM mandatory)");
            }
            if (!decisionSigner.isHardwareBacked()) {
                v.add("DecisionSigner must be hardware-backed (HSM/KMS) in production"
                        + (requireHardwareBackedSigner ? " (require-hardware-backed-signer=true)" : ""));
            }
        }
        if (!requireTenantIsolatedKeys && !allowSharedKeyInProduction) {
            v.add("trustrail.authorization.signing.require-tenant-isolated-keys must be true in production"
                    + " unless allow-shared-key-in-production=true is explicitly approved");
        }
        if (requireTenantIsolatedKeys && (signerResolver == null || signerResolver.tenantSignerCount() == 0)) {
            v.add("Tenant KMS isolation is required, but no dedicated tenant KMS signers are configured");
        }
        return v;
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
