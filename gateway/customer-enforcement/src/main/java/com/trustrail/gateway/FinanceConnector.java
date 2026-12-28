package com.trustrail.gateway;

import java.math.BigDecimal;

/**
 * Customer-owned execution adapter boundary for downstream ERP / bank APIs.
 *
 * <p><strong>Production implementation contract:</strong>
 * <ul>
 *   <li>Verify the customer-owned Ed25519 co-signature ({@code localCoSignature}
 *       over {@code coSignInput}) against the customer-trusted public key before
 *       initiating any funds movement.</li>
 *   <li>Enforce strict idempotency on {@code idempotencyReference} so retries or
 *       timeouts never release funds twice.</li>
 *   <li>Hold ERP / bank execution credentials exclusively inside this adapter
 *       boundary — never expose them to AI agents or TrustRail Cloud.</li>
 *   <li>Return {@code UNKNOWN} on uncertain network/timeout outcomes and resolve
 *       them deterministically via {@link #queryStatus(String)} before retrying.</li>
 *   <li>Keep {@link #isSimulated()} returning {@code false}; simulated connectors
 *       are unconditionally rejected when {@code trustrail.gateway.production-mode=true}.</li>
 * </ul>
 */
public interface FinanceConnector {

    GatewayModels.ExecutionOutcome execute(
            String jti,
            String idempotencyReference,
            BigDecimal amount,
            String currency,
            String beneficiaryFingerprint,
            String coSignInput,
            String localCoSignature);

    /**
     * Supplier-bound execution entry point called by {@link DualRootEnforcer}
     * so destination adapters can reject revoked, unverified, cooling-off, or
     * cross-supplier beneficiary mappings before initiating any payout.
     */
    default GatewayModels.ExecutionOutcome executeBound(
            String jti,
            String idempotencyReference,
            BigDecimal amount,
            String currency,
            String supplierId,
            String beneficiaryFingerprint,
            String coSignInput,
            String localCoSignature) {
        return execute(jti, idempotencyReference, amount, currency, beneficiaryFingerprint,
                coSignInput, localCoSignature);
    }

    String queryStatus(String executionReference);

    /**
     * Returns {@code true} for sandbox, mock, or simulated connectors.
     * Production startup rejects any connector returning {@code true}.
     */
    default boolean isSimulated() {
        return false;
    }
}
