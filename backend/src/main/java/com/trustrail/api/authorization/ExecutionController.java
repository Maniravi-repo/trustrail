package com.trustrail.api.authorization;

import java.util.UUID;

import com.trustrail.api.security.IntegrationActor;
import com.trustrail.api.security.IntegrationActorResolver;
import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/executions")
public class ExecutionController {

    private final IntegrationActorResolver integrationActorResolver;
    private final ExecutionConsumeService consumeService;

    public ExecutionController(
            IntegrationActorResolver integrationActorResolver,
            ExecutionConsumeService consumeService) {
        this.integrationActorResolver = integrationActorResolver;
        this.consumeService = consumeService;
    }

    @PostMapping("/consume")
    public ConsumeResponse consume(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @RequestHeader("Idempotency-Key") String idempotencyKey,
            @Valid @RequestBody ConsumeRequest request) {
        IntegrationActor actor = integrationActorResolver.requireIntegration(tenantId);
        return consumeService.consume(actor, idempotencyKey, request);
    }
}
