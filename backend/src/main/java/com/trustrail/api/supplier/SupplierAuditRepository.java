package com.trustrail.api.supplier;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

import com.trustrail.api.audit.AuditChainWriter;
import org.springframework.stereotype.Repository;

@Repository
public class SupplierAuditRepository {

    private final AuditChainWriter auditChainWriter;

    public SupplierAuditRepository(AuditChainWriter auditChainWriter) {
        this.auditChainWriter = auditChainWriter;
    }

    public void supplierRegistered(UUID tenantId, UUID actorId, SupplierRecord supplier) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("supplierKey", supplier.supplierKey());
        payload.put("name", supplier.name());
        payload.put("countryCode", supplier.countryCode());
        payload.put("status", supplier.status());
        auditChainWriter.append(tenantId, actorId, "SUPPLIER_REGISTERED", "SUPPLIER", supplier.id(), payload);
    }

    public void bankAccountAdded(UUID tenantId, UUID actorId, BankAccountRecord account) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("supplierId", account.supplierId());
        payload.put("bankCountry", account.bankCountry());
        payload.put("currency", account.currency());
        payload.put("verificationStatus", account.verificationStatus());
        payload.put("status", account.status());
        auditChainWriter.append(
                tenantId, actorId, "SUPPLIER_BANK_ACCOUNT_ADDED", "SUPPLIER_BANK_ACCOUNT", account.id(), payload);
    }

    public void bankAccountVerified(UUID tenantId, UUID actorId, BankAccountRecord account) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("supplierId", account.supplierId());
        payload.put("bankCountry", account.bankCountry());
        payload.put("currency", account.currency());
        payload.put("accountVersion", account.accountVersion());
        payload.put("verificationStatus", account.verificationStatus());
        payload.put("verifiedBy", account.verifiedBy());
        payload.put("verifiedAt", account.verifiedAt());
        payload.put("activatesAt", account.activatesAt());
        auditChainWriter.append(
                tenantId, actorId, "SUPPLIER_BANK_ACCOUNT_VERIFIED", "SUPPLIER_BANK_ACCOUNT", account.id(), payload);
    }

    public void bankAccountChanged(
            UUID tenantId, UUID actorId, String previousFingerprint, int previousVersion, BankAccountRecord updated) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("supplierId", updated.supplierId());
        payload.put("previousFingerprint", previousFingerprint);
        payload.put("previousAccountVersion", previousVersion);
        payload.put("newFingerprint", updated.accountFingerprint());
        payload.put("newAccountVersion", updated.accountVersion());
        payload.put("bankCountry", updated.bankCountry());
        payload.put("currency", updated.currency());
        payload.put("verificationStatus", updated.verificationStatus());
        auditChainWriter.append(
                tenantId, actorId, "SUPPLIER_BANK_ACCOUNT_CHANGED", "SUPPLIER_BANK_ACCOUNT", updated.id(), payload);
    }

    public void bankAccountRevoked(
            UUID tenantId, UUID actorId, int previousVersion, BankAccountRecord revoked, String reason) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("supplierId", revoked.supplierId());
        payload.put("accountFingerprint", revoked.accountFingerprint());
        payload.put("previousAccountVersion", previousVersion);
        payload.put("newAccountVersion", revoked.accountVersion());
        payload.put("status", revoked.status());
        payload.put("reason", reason);
        auditChainWriter.append(
                tenantId, actorId, "SUPPLIER_BANK_ACCOUNT_REVOKED", "SUPPLIER_BANK_ACCOUNT", revoked.id(), payload);
    }
}
