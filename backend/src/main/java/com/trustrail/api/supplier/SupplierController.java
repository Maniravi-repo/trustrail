package com.trustrail.api.supplier;

import java.net.URI;
import java.util.List;
import java.util.UUID;

import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantActorResolver;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1")
public class SupplierController {

    private final TenantActorResolver actorResolver;
    private final SupplierPassportService supplierService;
    private final BeneficiarySyncOutboxService syncOutboxService;

    public SupplierController(
            TenantActorResolver actorResolver,
            SupplierPassportService supplierService,
            BeneficiarySyncOutboxService syncOutboxService) {
        this.actorResolver = actorResolver;
        this.supplierService = supplierService;
        this.syncOutboxService = syncOutboxService;
    }

    @GetMapping("/suppliers")
    public List<SupplierResponse> list(@RequestHeader("X-Tenant-ID") UUID tenantId) {
        return supplierService.listSuppliers(actorResolver.requireActor(tenantId));
    }

    @GetMapping("/suppliers/{supplierId}/bank-accounts")
    public List<BankAccountResponse> listBankAccounts(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable UUID supplierId) {
        return supplierService.listBankAccounts(actorResolver.requireActor(tenantId), supplierId);
    }

    @PostMapping("/suppliers")
    public ResponseEntity<SupplierResponse> register(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @Valid @RequestBody SupplierCreateRequest request) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        actor.requireAnyRole("ADMIN", "FINANCE");
        SupplierResponse response = supplierService.register(actor, request);
        return ResponseEntity.created(URI.create("/api/v1/suppliers/" + response.id())).body(response);
    }

    @PostMapping("/suppliers/{supplierId}/bank-accounts")
    public ResponseEntity<BankAccountResponse> addBankAccount(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable UUID supplierId,
            @Valid @RequestBody BankAccountCreateRequest request) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        actor.requireAnyRole("ADMIN", "FINANCE");
        BankAccountResponse response = supplierService.addBankAccount(actor, supplierId, request);
        return ResponseEntity.created(URI.create("/api/v1/bank-accounts/" + response.id())).body(response);
    }

    @PostMapping("/bank-accounts/{bankAccountId}/verify")
    public BankAccountResponse verifyBankAccount(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable UUID bankAccountId) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        actor.requireAnyRole("ADMIN", "FINANCE");
        return supplierService.verifyBankAccount(actor, bankAccountId);
    }

    @PostMapping("/bank-accounts/{bankAccountId}/change")
    public BankAccountResponse changeBankAccount(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable UUID bankAccountId,
            @Valid @RequestBody BankAccountChangeRequest request) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        actor.requireAnyRole("ADMIN", "FINANCE");
        return supplierService.changeBankAccount(actor, bankAccountId, request);
    }

    @PostMapping("/bank-accounts/{bankAccountId}/revoke")
    public BankAccountResponse revokeBankAccount(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable UUID bankAccountId,
            @Valid @RequestBody BankAccountRevokeRequest request) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        actor.requireAnyRole("ADMIN", "FINANCE");
        return supplierService.revokeBankAccount(actor, bankAccountId, request);
    }

    @GetMapping("/bank-accounts/{bankAccountId}/sync-status")
    public java.util.Map<String, Object> bankAccountSyncStatus(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable UUID bankAccountId) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        actor.requireAnyRole("ADMIN", "FINANCE", "AUDITOR");
        BankAccountResponse account = supplierService.getBankAccountStatus(actor, bankAccountId);
        return java.util.Map.of(
                "bankAccount", account,
                "outbox", syncOutboxService.listByAccount(actor.tenantId(), bankAccountId),
                "deadLetterCount", syncOutboxService.deadLetterCount(actor.tenantId()));
    }

    @PostMapping("/beneficiary-sync/outbox/dispatch")
    public java.util.Map<String, Integer> dispatchBeneficiarySyncOutbox(
            @RequestHeader("X-Tenant-ID") UUID tenantId) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        actor.requireAnyRole("ADMIN", "FINANCE");
        return syncOutboxService.processPending(actor.tenantId(), 25, java.time.Instant.now());
    }

    @PostMapping("/beneficiary-sync/outbox/{outboxId}/requeue")
    public java.util.Map<String, Object> requeueBeneficiarySyncDeadLetter(
            @RequestHeader("X-Tenant-ID") UUID tenantId,
            @PathVariable UUID outboxId) {
        TenantActor actor = actorResolver.requireActor(tenantId);
        actor.requireAnyRole("ADMIN");
        boolean requeued = syncOutboxService.requeueDeadLetter(actor.tenantId(), outboxId);
        if (!requeued) {
            throw new org.springframework.web.server.ResponseStatusException(
                    org.springframework.http.HttpStatus.CONFLICT, "Outbox record not found or not DEAD_LETTER");
        }
        return java.util.Map.of("requeued", true, "outboxId", outboxId);
    }
}
