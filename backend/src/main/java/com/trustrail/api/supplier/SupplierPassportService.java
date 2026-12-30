package com.trustrail.api.supplier;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantContext;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.lang.Nullable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class SupplierPassportService {

    private final SupplierRepository supplierRepository;
    private final SupplierAuditRepository auditRepository;
    private final TenantContext tenantContext;
    private final long coolingOffSeconds;
    private final BeneficiarySyncOutboxService syncOutboxService;
    private final SupplierAccountFingerprintService fingerprintService;

    public SupplierPassportService(
            SupplierRepository supplierRepository,
            SupplierAuditRepository auditRepository,
            TenantContext tenantContext,
            long coolingOffSeconds) {
        this(supplierRepository, auditRepository, tenantContext, coolingOffSeconds, null, null);
    }

    public SupplierPassportService(
            SupplierRepository supplierRepository,
            SupplierAuditRepository auditRepository,
            TenantContext tenantContext,
            long coolingOffSeconds,
            @Nullable BeneficiarySyncOutboxService syncOutboxService) {
        this(supplierRepository, auditRepository, tenantContext, coolingOffSeconds, syncOutboxService, null);
    }

    @Autowired
    public SupplierPassportService(
            SupplierRepository supplierRepository,
            SupplierAuditRepository auditRepository,
            TenantContext tenantContext,
            @Value("${trustrail.supplier.bank-account-cooling-off-seconds:86400}") long coolingOffSeconds,
            @Nullable BeneficiarySyncOutboxService syncOutboxService,
            @Nullable SupplierAccountFingerprintService fingerprintService) {
        this.supplierRepository = supplierRepository;
        this.auditRepository = auditRepository;
        this.tenantContext = tenantContext;
        this.coolingOffSeconds = Math.max(0, coolingOffSeconds);
        this.syncOutboxService = syncOutboxService;
        this.fingerprintService = fingerprintService;
    }

    @Transactional(readOnly = true)
    public List<SupplierResponse> listSuppliers(TenantActor actor) {
        tenantContext.setTenant(actor.tenantId());
        return supplierRepository.listSuppliers(actor.tenantId()).stream()
                .map(SupplierResponse::from)
                .toList();
    }

    @Transactional(readOnly = true)
    public List<BankAccountResponse> listBankAccounts(TenantActor actor, UUID supplierId) {
        tenantContext.setTenant(actor.tenantId());
        Instant now = Instant.now();
        return supplierRepository.listBankAccounts(actor.tenantId(), supplierId).stream()
                .map(account -> toResponseWithSyncStatus(actor.tenantId(), account, now))
                .toList();
    }

    @Transactional
    public SupplierResponse register(TenantActor actor, SupplierCreateRequest request) {
        tenantContext.setTenant(actor.tenantId());
        SupplierRecord supplier;
        try {
            supplier = supplierRepository.insertSupplier(actor.tenantId(), request);
        } catch (DuplicateKeyException exception) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Supplier key already exists in this tenant");
        }
        auditRepository.supplierRegistered(actor.tenantId(), actor.userId(), supplier);
        return SupplierResponse.from(supplier);
    }

    @Transactional
    public BankAccountResponse addBankAccount(
            TenantActor actor, UUID supplierId, BankAccountCreateRequest request) {
        tenantContext.setTenant(actor.tenantId());
        SupplierRecord supplier = supplierRepository.findSupplierByIdForUpdate(actor.tenantId(), supplierId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Supplier not found in tenant"));
        if (!"ACTIVE".equals(supplier.status())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "A blocked supplier cannot receive bank accounts");
        }

        BankAccountRecord account;
        try {
            if (fingerprintService != null) {
                SupplierAccountFingerprintService.ComputedFingerprint fp = fingerprintService.resolve(
                        request.accountFingerprint(), request.bankCountry(), request.currency(),
                        request.routingCode(), request.accountNumber(), request.evidenceReference());
                account = supplierRepository.insertBankAccount(
                        actor.tenantId(), supplierId, actor.userId(), request,
                        fp.fingerprint(), fp.keyId(), fp.algorithm());
            } else {
                account = supplierRepository.insertBankAccount(actor.tenantId(), supplierId, actor.userId(), request);
            }
        } catch (DuplicateKeyException exception) {
            throw new ResponseStatusException(
                    HttpStatus.CONFLICT, "This account fingerprint already exists for the supplier");
        }
        auditRepository.bankAccountAdded(actor.tenantId(), actor.userId(), account);
        return BankAccountResponse.from(account, "PENDING_VERIFICATION", false);
    }

    @Transactional
    public BankAccountResponse verifyBankAccount(TenantActor actor, UUID bankAccountId) {
        tenantContext.setTenant(actor.tenantId());
        BankAccountRecord account = supplierRepository.findBankAccountByIdForUpdate(actor.tenantId(), bankAccountId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Bank account not found in tenant"));
        if ("REVOKED".equals(account.status())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "A revoked bank account cannot be verified");
        }
        Instant now = Instant.now();
        if ("VERIFIED".equals(account.verificationStatus())) {
            return toResponseWithSyncStatus(actor.tenantId(), account, now);
        }
        if (account.createdBy() != null && account.createdBy().equals(actor.userId())) {
            throw new ResponseStatusException(
                    HttpStatus.FORBIDDEN, "The user who registered a bank account cannot verify it");
        }

        Timestamp activatesAt = Timestamp.from(now.plusSeconds(coolingOffSeconds));
        BankAccountRecord verified = supplierRepository.markBankAccountVerified(
                actor.tenantId(), bankAccountId, actor.userId(), activatesAt);
        auditRepository.bankAccountVerified(actor.tenantId(), actor.userId(), verified);

        enqueueAndDispatchBestEffort(actor.tenantId(), verified, "ACTIVE", now);
        return toResponseWithSyncStatus(actor.tenantId(), verified, now);
    }

    @Transactional
    public BankAccountResponse changeBankAccount(
            TenantActor actor, UUID bankAccountId, BankAccountChangeRequest request) {
        tenantContext.setTenant(actor.tenantId());
        BankAccountRecord existing = supplierRepository.findBankAccountByIdForUpdate(actor.tenantId(), bankAccountId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Bank account not found in tenant"));
        if ("REVOKED".equals(existing.status())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "A revoked bank account cannot be modified");
        }
        BankAccountRecord updated;
        try {
            if (fingerprintService != null) {
                SupplierAccountFingerprintService.ComputedFingerprint fp = fingerprintService.resolve(
                        request.accountFingerprint(), request.bankCountry(), request.currency(),
                        request.routingCode(), request.accountNumber(), request.evidenceReference());
                updated = supplierRepository.changeBankAccount(
                        actor.tenantId(), bankAccountId, actor.userId(), request,
                        fp.fingerprint(), fp.keyId(), fp.algorithm());
            } else {
                updated = supplierRepository.changeBankAccount(actor.tenantId(), bankAccountId, actor.userId(), request);
            }
        } catch (DuplicateKeyException exception) {
            throw new ResponseStatusException(
                    HttpStatus.CONFLICT, "This account fingerprint already exists for the supplier");
        }
        Instant now = Instant.now();
        auditRepository.bankAccountChanged(
                actor.tenantId(), actor.userId(), existing.accountFingerprint(), existing.accountVersion(), updated);
        enqueueAndDispatchBestEffort(actor.tenantId(), updated, "PENDING", now);
        return toResponseWithSyncStatus(actor.tenantId(), updated, now);
    }

    @Transactional
    public BankAccountResponse revokeBankAccount(
            TenantActor actor, UUID bankAccountId, BankAccountRevokeRequest request) {
        tenantContext.setTenant(actor.tenantId());
        BankAccountRecord existing = supplierRepository.findBankAccountByIdForUpdate(actor.tenantId(), bankAccountId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Bank account not found in tenant"));
        Instant now = Instant.now();
        if ("REVOKED".equals(existing.status())) {
            return toResponseWithSyncStatus(actor.tenantId(), existing, now);
        }
        BankAccountRecord revoked = supplierRepository.revokeBankAccount(actor.tenantId(), bankAccountId);
        auditRepository.bankAccountRevoked(
                actor.tenantId(), actor.userId(), existing.accountVersion(), revoked, request.reason());
        enqueueAndDispatchBestEffort(actor.tenantId(), revoked, "REVOKED", now);
        return toResponseWithSyncStatus(actor.tenantId(), revoked, now);
    }

    @Transactional(readOnly = true)
    public BankAccountResponse getBankAccountStatus(TenantActor actor, UUID bankAccountId) {
        tenantContext.setTenant(actor.tenantId());
        BankAccountRecord account = supplierRepository.findBankAccountByIdForUpdate(actor.tenantId(), bankAccountId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Bank account not found in tenant"));
        return toResponseWithSyncStatus(actor.tenantId(), account, Instant.now());
    }

    private void enqueueAndDispatchBestEffort(UUID tenantId, BankAccountRecord account, String status, Instant now) {
        if (syncOutboxService == null) {
            return;
        }
        syncOutboxService.enqueueForTenantGateways(tenantId, account, status, now);
        syncOutboxService.processPendingForAccount(tenantId, account.id(), 25, now);
    }

    private BankAccountResponse toResponseWithSyncStatus(UUID tenantId, BankAccountRecord account, Instant now) {
        if (syncOutboxService == null) {
            return BankAccountResponse.from(account, "UNKNOWN", false);
        }
        String expectedStatus = "REVOKED".equals(account.status())
                ? "REVOKED"
                : ("VERIFIED".equals(account.verificationStatus()) ? "ACTIVE" : "PENDING");
        String syncStatus = syncOutboxService.syncStatusForAccount(
                tenantId, account.id(), account.accountVersion(), expectedStatus);
        boolean ready = BeneficiarySyncOutboxService.isPaymentReady(account, syncStatus, now);
        return BankAccountResponse.from(account, syncStatus, ready);
    }
}
