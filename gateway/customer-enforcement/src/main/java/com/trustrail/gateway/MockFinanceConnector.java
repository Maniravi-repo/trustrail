package com.trustrail.gateway;

import java.math.BigDecimal;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.stereotype.Component;

/**
 * Sandbox mock finance connector. Never moves real money or touches a bank.
 * Supports SUCCEEDED, FAILED, TIMEOUT (producing UNKNOWN), and status reconciliation.
 */
@Component
public class MockFinanceConnector {

    private final Map<String, String> authoritativeLedger = new ConcurrentHashMap<>();

    public GatewayModels.ExecutionOutcome execute(
            String jti, BigDecimal amount, String currency, String simulationMode) {
        String mode = simulationMode == null || simulationMode.isBlank()
                ? "SUCCEEDED" : simulationMode.trim().toUpperCase(java.util.Locale.ROOT);
        String reference = "MOCK-BANK-" + UUID.randomUUID().toString().substring(0, 12);

        return switch (mode) {
            case "FAILED" -> {
                authoritativeLedger.put(reference, "FAILED");
                yield new GatewayModels.ExecutionOutcome("FAILED", reference, "Mock bank rejected payment");
            }
            case "TIMEOUT" -> {
                // Simulate bank accepting payment while network response timed out.
                authoritativeLedger.put(reference, "SUCCEEDED");
                yield new GatewayModels.ExecutionOutcome("UNKNOWN", reference, "Gateway timed out waiting for bank response");
            }
            default -> {
                authoritativeLedger.put(reference, "SUCCEEDED");
                yield new GatewayModels.ExecutionOutcome("SUCCEEDED", reference,
                        "Mock bank executed " + amount.toPlainString() + " " + currency + " for jti=" + jti);
            }
        };
    }

    public String queryStatus(String executionReference) {
        return authoritativeLedger.getOrDefault(executionReference, "UNKNOWN");
    }
}
