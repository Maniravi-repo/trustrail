package com.trustrail.gateway;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/gateway/v1")
public class GatewayController {

    private final DualRootEnforcer enforcer;
    private final ExecutionLedger ledger;
    private final ConfirmationOutbox outbox;
    private final String authToken;
    private final String revocationAuthToken;

    public GatewayController(
            DualRootEnforcer enforcer,
            ExecutionLedger ledger,
            ConfirmationOutbox outbox,
            @Value("${trustrail.gateway.auth-token:}") String authToken,
            @Value("${trustrail.gateway.revocation-auth-token:}") String revocationAuthToken) {
        this.enforcer = enforcer;
        this.ledger = ledger;
        this.outbox = outbox;
        this.authToken = authToken;
        this.revocationAuthToken = revocationAuthToken;
    }

    private void requireToken(String expected, String supplied, String label) {
        if (expected == null || expected.isBlank()) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,
                    label + " is not configured (failing closed)");
        }
        if (supplied == null || !MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.UTF_8),
                supplied.getBytes(StandardCharsets.UTF_8))) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid " + label);
        }
    }

    private void requireGatewayAuth(String suppliedToken) {
        requireToken(authToken, suppliedToken, "gateway caller credential");
    }

    private void requireRevocationAuth(String suppliedToken) {
        // Privilege separation: revocation updates MUST use a dedicated revocation credential.
        requireToken(revocationAuthToken, suppliedToken, "revocation credential");
    }

    @PostMapping("/execute")
    public GatewayModels.LedgerEntry execute(
            @RequestHeader(value = "X-Gateway-Auth", required = false) String callerToken,
            @RequestBody GatewayModels.ExecutePaymentRequest request) {
        requireGatewayAuth(callerToken);
        return enforcer.verifyAndExecute(request);
    }

    @PostMapping("/revocations")
    public GatewayModels.GatewayStatusResponse applyRevocation(
            @RequestHeader(value = "X-Revocation-Auth", required = false) String revocationToken,
            @RequestBody GatewayModels.RevocationUpdateRequest request) {
        requireRevocationAuth(revocationToken);
        enforcer.applyRevocation(request);
        return enforcer.status();
    }

    @PostMapping("/outbox/flush")
    public java.util.Map<String, Object> flushOutbox(
            @RequestHeader(value = "X-Gateway-Auth", required = false) String callerToken) {
        requireGatewayAuth(callerToken);
        int sent = enforcer.flushPendingConfirmations();
        return java.util.Map.of(
                "sent", sent,
                "pendingRemaining", enforcer.pendingConfirmCount(),
                "deadLetterCount", outbox.countDeadLetter());
    }

    @GetMapping("/outbox/dead-letter")
    public java.util.List<GatewayModels.OutboxRecord> listDeadLetters(
            @RequestHeader(value = "X-Gateway-Auth", required = false) String callerToken,
            @org.springframework.web.bind.annotation.RequestParam(defaultValue = "50") int limit) {
        requireGatewayAuth(callerToken);
        return outbox.listDeadLetter(limit);
    }

    @GetMapping("/executions/{jti}")
    public GatewayModels.LedgerEntry get(
            @RequestHeader(value = "X-Gateway-Auth", required = false) String callerToken,
            @PathVariable String jti) {
        requireGatewayAuth(callerToken);
        return ledger.find(jti)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Execution not found"));
    }

    @PostMapping("/executions/{jti}/reconcile")
    public GatewayModels.LedgerEntry reconcile(
            @RequestHeader(value = "X-Gateway-Auth", required = false) String callerToken,
            @PathVariable String jti) {
        requireGatewayAuth(callerToken);
        return enforcer.reconcile(jti);
    }

    @GetMapping("/status")
    public GatewayModels.GatewayStatusResponse status(
            @RequestHeader(value = "X-Gateway-Auth", required = false) String callerToken) {
        requireGatewayAuth(callerToken);
        return enforcer.status();
    }
}
