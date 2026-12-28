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

    public SupplierController(TenantActorResolver actorResolver, SupplierPassportService supplierService) {
        this.actorResolver = actorResolver;
        this.supplierService = supplierService;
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
}
