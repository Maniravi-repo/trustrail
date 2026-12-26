package com.trustrail.gateway;

/**
 * Contract connecting the customer-side enforcement gateway back to TrustRail Cloud
 * so gateway executions consume one-time authorizations before payment and report
 * final outcomes afterward (closing F-03).
 */
public interface CloudControlPlaneClient {

    boolean isEnabled();

    void consume(String authorizationToken, String transactionHash, String gatewayId, String idempotencyKey);

    void confirm(String decisionId, String executionReference, String executionStatus, String idempotencyKey);
}
