package com.trustrail.gateway;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

/**
 * Sandbox/test implementation of {@link FinanceConnector}. Never moves real money.
 * Registered only when {@code trustrail.gateway.finance-connector.mode=mock} (default
 * for local/sandbox runs) and unconditionally rejected in production mode.
 */
@Component
@ConditionalOnProperty(name = "trustrail.gateway.finance-connector.mode", havingValue = "mock", matchIfMissing = true)
public class MockFinanceConnector implements FinanceConnector {

    public enum Mode {
        SUCCEEDED, FAILED, TIMEOUT, THROW_AFTER_ACCEPT
    }

    private final Map<String, String> authoritativeLedger = new ConcurrentHashMap<>();
    private final AtomicInteger invocationCount = new AtomicInteger();
    private volatile Mode mode = Mode.SUCCEEDED;
    private volatile String trustedGatewayPublicKeyX509Base64;

    @Autowired
    public MockFinanceConnector(GatewaySigningProvider gatewaySigner) {
        this.trustedGatewayPublicKeyX509Base64 = gatewaySigner.publicKeyX509Base64();
    }

    @Override
    public boolean isSimulated() {
        return true;
    }

    void setModeForTest(Mode mode) {
        this.mode = mode == null ? Mode.SUCCEEDED : mode;
    }

    void setTrustedGatewayKeyForTest(String publicKeyX509Base64) {
        this.trustedGatewayPublicKeyX509Base64 = publicKeyX509Base64;
    }

    int invocationCount() {
        return invocationCount.get();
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
        if (trustedGatewayPublicKeyX509Base64 == null || trustedGatewayPublicKeyX509Base64.isBlank()) {
            throw new SecurityException("Connector missing trusted customer gateway public key");
        }
        if (coSignInput == null || localCoSignature == null || localCoSignature.isBlank()
                || !GatewaySigner.verifyEd25519(
                        trustedGatewayPublicKeyX509Base64,
                        coSignInput.getBytes(StandardCharsets.UTF_8),
                        localCoSignature)) {
            throw new SecurityException("Connector rejected payment: invalid or missing customer co-signature");
        }

        invocationCount.incrementAndGet();
        String existing = authoritativeLedger.get(idempotencyReference);
        if (existing != null) {
            return new GatewayModels.ExecutionOutcome(
                    existing, idempotencyReference, "Idempotent replay at mock bank");
        }

        return switch (mode) {
            case FAILED -> {
                authoritativeLedger.put(idempotencyReference, "FAILED");
                yield new GatewayModels.ExecutionOutcome(
                        "FAILED", idempotencyReference, "Mock bank rejected payment");
            }
            case TIMEOUT -> {
                authoritativeLedger.put(idempotencyReference, "SUCCEEDED");
                yield new GatewayModels.ExecutionOutcome(
                        "UNKNOWN", idempotencyReference, "Gateway timed out waiting for bank response");
            }
            case THROW_AFTER_ACCEPT -> {
                authoritativeLedger.put(idempotencyReference, "SUCCEEDED");
                throw new RuntimeException("Simulated network drop after bank accepted " + idempotencyReference);
            }
            case SUCCEEDED -> {
                authoritativeLedger.put(idempotencyReference, "SUCCEEDED");
                yield new GatewayModels.ExecutionOutcome(
                        "SUCCEEDED", idempotencyReference,
                        "Mock bank executed " + amount.toPlainString() + " " + currency
                                + " to " + beneficiaryFingerprint + " for jti=" + jti);
            }
        };
    }

    @Override
    public String queryStatus(String executionReference) {
        return authoritativeLedger.getOrDefault(executionReference, "UNKNOWN");
    }
}
