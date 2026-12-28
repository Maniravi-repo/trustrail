package com.trustrail.api.authorization;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PreDestroy;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Resolves the {@link DecisionSigner} strictly from the server-derived
 * authenticated {@code tenantId} and controlled server configuration.
 *
 * <p>Callers/agents can never supply a KMS key ARN, role ARN, or ExternalId.
 * When {@code trustrail.authorization.signing.require-tenant-isolated-keys=true},
 * any tenant without a dedicated configured KMS signer fails closed instead of
 * falling back to the shared default signer. Duplicate {@code keyArn} entries
 * across tenants are rejected at startup.
 */
@Component
public class TenantDecisionSignerResolver {

    public record TenantKeyConfig(
            String keyArn,
            String region,
            String keyId,
            String assumeRoleArn,
            String externalId) { }

    private final DecisionSigner defaultSigner;
    private final Map<UUID, DecisionSigner> tenantSigners;
    private final List<DecisionSigner> managedTenantSigners;
    private final boolean requireTenantIsolatedKeys;

    @Autowired
    public TenantDecisionSignerResolver(
            DecisionSigner defaultSigner,
            ObjectMapper objectMapper,
            @Value("${trustrail.authorization.signing.tenant-keys-json:}") String tenantKeysJson,
            @Value("${trustrail.authorization.signing.require-tenant-isolated-keys:false}") boolean requireTenantIsolatedKeys) {
        this(defaultSigner,
                parseTenantConfigs(objectMapper, tenantKeysJson),
                requireTenantIsolatedKeys,
                cfg -> new AwsKmsDecisionSigner(
                        cfg.keyArn(), cfg.region(), cfg.keyId(), cfg.assumeRoleArn(), cfg.externalId()));
    }

    TenantDecisionSignerResolver(
            DecisionSigner defaultSigner,
            Map<UUID, TenantKeyConfig> configs,
            boolean requireTenantIsolatedKeys,
            Function<TenantKeyConfig, DecisionSigner> signerFactory) {
        if (defaultSigner == null) {
            throw new IllegalArgumentException("Default DecisionSigner is required");
        }
        this.defaultSigner = defaultSigner;
        this.requireTenantIsolatedKeys = requireTenantIsolatedKeys;

        Map<UUID, DecisionSigner> resolved = new LinkedHashMap<>();
        List<DecisionSigner> managed = new ArrayList<>();
        Set<String> seenKeyArns = new HashSet<>();
        if (configs != null) {
            for (Map.Entry<UUID, TenantKeyConfig> entry : configs.entrySet()) {
                UUID tenantId = entry.getKey();
                TenantKeyConfig cfg = entry.getValue();
                if (tenantId == null || cfg == null) {
                    throw new IllegalStateException("Invalid null tenant signer mapping entry (failing closed)");
                }
                if (isBlank(cfg.keyArn()) || isBlank(cfg.region())) {
                    throw new IllegalStateException(
                            "Tenant signer config for " + tenantId + " requires non-blank keyArn and region");
                }
                String normalizedArn = cfg.keyArn().trim();
                if (!seenKeyArns.add(normalizedArn)) {
                    throw new IllegalStateException(
                            "Duplicate KMS keyArn assigned to multiple tenants: " + normalizedArn + " (failing closed)");
                }
                if (!isBlank(cfg.assumeRoleArn()) && isBlank(cfg.externalId())) {
                    throw new IllegalStateException(
                            "Tenant signer config for " + tenantId
                                    + " requires non-blank externalId when assumeRoleArn is set");
                }
                DecisionSigner signer = signerFactory.apply(cfg);
                if (signer == null) {
                    throw new IllegalStateException(
                            "Signer factory returned null for tenantId=" + tenantId + " (failing closed)");
                }
                resolved.put(tenantId, signer);
                managed.add(signer);
            }
        }
        this.tenantSigners = Collections.unmodifiableMap(resolved);
        this.managedTenantSigners = Collections.unmodifiableList(managed);
    }

    /**
     * Convenience wrapper for single-signer callers and unit tests.
     */
    public static TenantDecisionSignerResolver single(DecisionSigner defaultSigner) {
        return new TenantDecisionSignerResolver(defaultSigner, Map.of(), false, cfg -> {
            throw new IllegalStateException("No tenant KMS signer configured");
        });
    }

    public DecisionSigner resolveForTenant(UUID tenantId) {
        if (tenantId == null) {
            throw new IllegalArgumentException("Authenticated tenantId is required to resolve a DecisionSigner");
        }
        DecisionSigner tenantSigner = tenantSigners.get(tenantId);
        if (tenantSigner != null) {
            return tenantSigner;
        }
        if (requireTenantIsolatedKeys) {
            throw new IllegalStateException(
                    "No dedicated tenant-scoped KMS signing key configured for tenantId=" + tenantId
                            + " (failing closed; shared fallback disabled)");
        }
        return defaultSigner;
    }

    public Collection<DecisionSigner> allSigners() {
        List<DecisionSigner> all = new ArrayList<>();
        all.add(defaultSigner);
        all.addAll(managedTenantSigners);
        return Collections.unmodifiableList(all);
    }

    @PreDestroy
    public void close() {
        for (DecisionSigner signer : managedTenantSigners) {
            if (signer instanceof AwsKmsDecisionSigner awsSigner) {
                awsSigner.close();
            }
        }
    }

    private static Map<UUID, TenantKeyConfig> parseTenantConfigs(ObjectMapper mapper, String rawJson) {
        if (rawJson == null || rawJson.isBlank()) {
            return Map.of();
        }
        try {
            Map<String, TenantKeyConfig> raw = mapper.readValue(
                    rawJson.trim(), new TypeReference<LinkedHashMap<String, TenantKeyConfig>>() { });
            Map<UUID, TenantKeyConfig> parsed = new LinkedHashMap<>();
            for (Map.Entry<String, TenantKeyConfig> entry : raw.entrySet()) {
                UUID tenantId = UUID.fromString(entry.getKey().trim());
                parsed.put(tenantId, entry.getValue());
            }
            return parsed;
        } catch (Exception exception) {
            throw new IllegalStateException(
                    "Invalid trustrail.authorization.signing.tenant-keys-json configuration (failing closed)",
                    exception);
        }
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
