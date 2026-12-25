package com.trustrail.api.authorization;

import java.util.UUID;

import com.trustrail.api.security.IntegrationActor;
import com.trustrail.api.security.IntegrationActorResolver;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/executions")
public class ExecutionConfirmationController {

    private final IntegrationActorResolver integrationActorResolver;
    private final ExecutionConfirmationService confirmationService;

    public ExecutionConfirmationController(
            IntegrationActorResolver integrationActorResolver,
            ExecutionConfirmationService confirmationService) {
        this.integrationActorResolver = integrationActorResolver;
        this.confirmationService = confirmationService;
    }

    @PostMapping("/confirm")
    public ResponseEntity<ExecutionReceiptResponse> confirm(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @RequestHeader("Idempotency-Key") String idempotencyKey,
            @Valid @RequestBody ExecutionConfirmationRequest request) {
        IntegrationActor actor = integrationActorResolver.requireIntegration(tenantId);
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(confirmationService.confirm(actor, idempotencyKey, request));
    }
}
