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
    private final String authToken;

    public GatewayController(
            DualRootEnforcer enforcer,
            ExecutionLedger ledger,
            @Value("${trustrail.gateway.auth-token:}") String authToken) {
        this.enforcer = enforcer;
        this.ledger = ledger;
        this.authToken = authToken;
    }

    private void requireGatewayAuth(String suppliedToken) {
        if (authToken == null || authToken.isBlank()) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,
                    "Gateway auth token is not configured (failing closed)");
        }
        if (suppliedToken == null || !MessageDigest.isEqual(
                authToken.getBytes(StandardCharsets.UTF_8),
                suppliedToken.getBytes(StandardCharsets.UTF_8))) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid gateway caller credential");
        }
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
            @RequestHeader(value = "X-Gateway-Auth", required = false) String callerToken,
            @RequestBody GatewayModels.RevocationUpdateRequest request) {
        requireGatewayAuth(callerToken);
        enforcer.applyRevocation(request);
        return enforcer.status();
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
