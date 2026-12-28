package com.trustrail.gateway;

import java.math.BigDecimal;

/**
 * Customer-owned execution adapter boundary for downstream ERP / bank APIs.
 * Real implementations must verify the customer Ed25519 co-signature before
 * releasing funds and enforce idempotency using idempotencyReference.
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

    String queryStatus(String executionReference);
}
