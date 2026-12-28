package com.trustrail.api.supplier;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.trustrail.api.authorization.TenantDecisionSignerResolver;
import com.trustrail.api.security.GatewayRevocationPushService;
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
    private final GatewayRevocationPushService gatewayRevocationPushService;
    private final TenantDecisionSignerResolver signerResolver;

    public SupplierPassportService(
            SupplierRepository supplierRepository,
            SupplierAuditRepository auditRepository,
            TenantContext tenantContext,
            long coolingOffSeconds) {
        this(supplierRepository, auditRepository, tenantContext, coolingOffSeconds, null, null);
    }

    @Autowired
    public SupplierPassportService(
            SupplierRepository supplierRepository,
            SupplierAuditRepository auditRepository,
            TenantContext tenantContext,
            @Value("${trustrail.supplier.bank-account-cooling-off-seconds:86400}") long coolingOffSeconds,
            @Nullable GatewayRevocationPushService gatewayRevocationPushService,
            @Nullable TenantDecisionSignerResolver signerResolver) {
        this.supplierRepository = supplierRepository;
        this.auditRepository = auditRepository;
        this.tenantContext = tenantContext;
        this.coolingOffSeconds = Math.max(0, coolingOffSeconds);
        this.gatewayRevocationPushService = gatewayRevocationPushService;
        this.signerResolver = signerResolver;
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
        return supplierRepository.listBankAccounts(actor.tenantId(), supplierId).stream()
                .map(BankAccountResponse::from)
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
            account = supplierRepository.insertBankAccount(actor.tenantId(), supplierId, actor.userId(), request);
        } catch (DuplicateKeyException exception) {
            throw new ResponseStatusException(
                    HttpStatus.CONFLICT, "This account fingerprint already exists for the supplier");
        }
        auditRepository.bankAccountAdded(actor.tenantId(), actor.userId(), account);
        return BankAccountResponse.from(account);
    }

    @Transactional
    public BankAccountResponse verifyBankAccount(TenantActor actor, UUID bankAccountId) {
        tenantContext.setTenant(actor.tenantId());
        BankAccountRecord account = supplierRepository.findBankAccountByIdForUpdate(actor.tenantId(), bankAccountId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Bank account not found in tenant"));
        if ("REVOKED".equals(account.status())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "A revoked bank account cannot be verified");
        }
        if ("VERIFIED".equals(account.verificationStatus())) {
            return BankAccountResponse.from(account);
        }
        if (account.createdBy() != null && account.createdBy().equals(actor.userId())) {
            throw new ResponseStatusException(
                    HttpStatus.FORBIDDEN, "The user who registered a bank account cannot verify it");
        }

        Timestamp activatesAt = Timestamp.from(Instant.now().plusSeconds(coolingOffSeconds));
        BankAccountRecord verified = supplierRepository.markBankAccountVerified(
                actor.tenantId(), bankAccountId, actor.userId(), activatesAt);
        auditRepository.bankAccountVerified(actor.tenantId(), actor.userId(), verified);
        return BankAccountResponse.from(verified);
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
            updated = supplierRepository.changeBankAccount(actor.tenantId(), bankAccountId, actor.userId(), request);
        } catch (DuplicateKeyException exception) {
            throw new ResponseStatusException(
                    HttpStatus.CONFLICT, "This account fingerprint already exists for the supplier");
        }
        auditRepository.bankAccountChanged(
                actor.tenantId(), actor.userId(), existing.accountFingerprint(), existing.accountVersion(), updated);
        pushBeneficiaryStateBestEffort(actor.tenantId(), updated, "PENDING");
        return BankAccountResponse.from(updated);
    }

    @Transactional
    public BankAccountResponse revokeBankAccount(
            TenantActor actor, UUID bankAccountId, BankAccountRevokeRequest request) {
        tenantContext.setTenant(actor.tenantId());
        BankAccountRecord existing = supplierRepository.findBankAccountByIdForUpdate(actor.tenantId(), bankAccountId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Bank account not found in tenant"));
        if ("REVOKED".equals(existing.status())) {
            return BankAccountResponse.from(existing);
        }
        BankAccountRecord revoked = supplierRepository.revokeBankAccount(actor.tenantId(), bankAccountId);
        auditRepository.bankAccountRevoked(
                actor.tenantId(), actor.userId(), existing.accountVersion(), revoked, request.reason());
        pushBeneficiaryStateBestEffort(actor.tenantId(), revoked, "REVOKED");
        return BankAccountResponse.from(revoked);
    }

    private void pushBeneficiaryStateBestEffort(UUID tenantId, BankAccountRecord account, String status) {
        if (gatewayRevocationPushService == null || signerResolver == null) {
            return;
        }
        gatewayRevocationPushService.pushBeneficiaryUpdate(
                tenantId, account.supplierId(), account.id(),
                account.accountFingerprint(), account.accountVersion(), status,
                Instant.now(), signerResolver.resolveForTenant(tenantId));
    }
}
