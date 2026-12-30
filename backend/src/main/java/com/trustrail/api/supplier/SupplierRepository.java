package com.trustrail.api.supplier;

import java.sql.Timestamp;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

@Repository
public class SupplierRepository {

    private static final RowMapper<SupplierRecord> SUPPLIER_ROW_MAPPER = (resultSet, rowNumber) ->
            new SupplierRecord(
                    resultSet.getObject("id", UUID.class),
                    resultSet.getObject("tenant_id", UUID.class),
                    resultSet.getString("supplier_key"),
                    resultSet.getString("name"),
                    resultSet.getString("country_code").trim(),
                    resultSet.getString("status"),
                    resultSet.getTimestamp("created_at").toInstant());

    private static final String BANK_ACCOUNT_COLUMNS = """
            id, tenant_id, supplier_id, account_fingerprint, fingerprint_key_id, fingerprint_algorithm,
            account_version, masked_account, bank_country, currency, verification_status,
            created_by, verified_by, verified_at, activates_at, status, created_at
            """;

    private static final RowMapper<BankAccountRecord> BANK_ACCOUNT_ROW_MAPPER = (resultSet, rowNumber) -> {
        Timestamp verifiedAt = resultSet.getTimestamp("verified_at");
        Timestamp activatesAt = resultSet.getTimestamp("activates_at");
        return new BankAccountRecord(
                resultSet.getObject("id", UUID.class),
                resultSet.getObject("tenant_id", UUID.class),
                resultSet.getObject("supplier_id", UUID.class),
                resultSet.getString("account_fingerprint"),
                resultSet.getString("fingerprint_key_id"),
                resultSet.getString("fingerprint_algorithm"),
                resultSet.getInt("account_version"),
                resultSet.getString("masked_account"),
                resultSet.getString("bank_country").trim(),
                resultSet.getString("currency").trim(),
                resultSet.getString("verification_status"),
                resultSet.getObject("created_by", UUID.class),
                resultSet.getObject("verified_by", UUID.class),
                verifiedAt == null ? null : verifiedAt.toInstant(),
                activatesAt == null ? null : activatesAt.toInstant(),
                resultSet.getString("status"),
                resultSet.getTimestamp("created_at").toInstant());
    };

    private final JdbcTemplate jdbcTemplate;

    public SupplierRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public SupplierRecord insertSupplier(UUID tenantId, SupplierCreateRequest request) {
        return jdbcTemplate.queryForObject("""
                INSERT INTO suppliers (tenant_id, supplier_key, name, country_code)
                VALUES (?, ?, ?, ?)
                RETURNING id, tenant_id, supplier_key, name, country_code, status, created_at
                """, SUPPLIER_ROW_MAPPER,
                tenantId, request.supplierKey(), request.name(), request.countryCode());
    }

    public List<SupplierRecord> listSuppliers(UUID tenantId) {
        return jdbcTemplate.query("""
                SELECT id, tenant_id, supplier_key, name, country_code, status, created_at
                FROM suppliers
                WHERE tenant_id = ?
                ORDER BY created_at DESC
                """, SUPPLIER_ROW_MAPPER, tenantId);
    }

    public List<BankAccountRecord> listBankAccounts(UUID tenantId, UUID supplierId) {
        return jdbcTemplate.query("""
                SELECT %s
                FROM supplier_bank_accounts
                WHERE tenant_id = ? AND supplier_id = ?
                ORDER BY created_at DESC
                """.formatted(BANK_ACCOUNT_COLUMNS), BANK_ACCOUNT_ROW_MAPPER, tenantId, supplierId);
    }

    public Optional<SupplierRecord> findSupplierByIdForUpdate(UUID tenantId, UUID supplierId) {
        List<SupplierRecord> suppliers = jdbcTemplate.query("""
                SELECT id, tenant_id, supplier_key, name, country_code, status, created_at
                FROM suppliers
                WHERE tenant_id = ? AND id = ?
                FOR UPDATE
                """, SUPPLIER_ROW_MAPPER, tenantId, supplierId);
        return suppliers.stream().findFirst();
    }

    public BankAccountRecord insertBankAccount(
            UUID tenantId, UUID supplierId, UUID createdBy, BankAccountCreateRequest request) {
        return insertBankAccount(tenantId, supplierId, createdBy, request,
                request.accountFingerprint(), "legacy-hmac-v1", "HMAC-SHA-256");
    }

    public BankAccountRecord insertBankAccount(
            UUID tenantId, UUID supplierId, UUID createdBy, BankAccountCreateRequest request,
            String computedFingerprint, String fingerprintKeyId, String fingerprintAlgorithm) {
        return jdbcTemplate.queryForObject("""
                INSERT INTO supplier_bank_accounts (
                    tenant_id, supplier_id, account_fingerprint, fingerprint_key_id, fingerprint_algorithm,
                    masked_account, bank_country, currency, evidence_reference, created_by
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                RETURNING %s
                """.formatted(BANK_ACCOUNT_COLUMNS), BANK_ACCOUNT_ROW_MAPPER,
                tenantId, supplierId, computedFingerprint, fingerprintKeyId, fingerprintAlgorithm,
                request.maskedAccount(), request.bankCountry(), request.currency(),
                request.evidenceReference(), createdBy);
    }

    public Optional<BankAccountRecord> findBankAccountByIdForUpdate(UUID tenantId, UUID bankAccountId) {
        List<BankAccountRecord> accounts = jdbcTemplate.query("""
                SELECT %s
                FROM supplier_bank_accounts
                WHERE tenant_id = ? AND id = ?
                FOR UPDATE
                """.formatted(BANK_ACCOUNT_COLUMNS), BANK_ACCOUNT_ROW_MAPPER, tenantId, bankAccountId);
        return accounts.stream().findFirst();
    }

    public BankAccountRecord markBankAccountVerified(
            UUID tenantId, UUID bankAccountId, UUID verifiedBy, Timestamp activatesAt) {
        jdbcTemplate.update("""
                UPDATE supplier_bank_accounts
                SET verification_status = 'VERIFIED', verified_by = ?, verified_at = now(), activates_at = ?
                WHERE tenant_id = ? AND id = ?
                """, verifiedBy, activatesAt, tenantId, bankAccountId);
        return findBankAccountByIdForUpdate(tenantId, bankAccountId)
                .orElseThrow(() -> new IllegalStateException("Bank account disappeared during a locked update"));
    }

    public BankAccountRecord revokeBankAccount(UUID tenantId, UUID bankAccountId) {
        jdbcTemplate.update("""
                UPDATE supplier_bank_accounts
                SET status = 'REVOKED',
                    account_version = account_version + 1
                WHERE tenant_id = ? AND id = ?
                """, tenantId, bankAccountId);
        return findBankAccountByIdForUpdate(tenantId, bankAccountId)
                .orElseThrow(() -> new IllegalStateException("Bank account disappeared during a locked update"));
    }

    public BankAccountRecord changeBankAccount(
            UUID tenantId, UUID bankAccountId, UUID changedBy, BankAccountChangeRequest request) {
        return changeBankAccount(tenantId, bankAccountId, changedBy, request,
                request.accountFingerprint(), "legacy-hmac-v1", "HMAC-SHA-256");
    }

    public BankAccountRecord changeBankAccount(
            UUID tenantId, UUID bankAccountId, UUID changedBy, BankAccountChangeRequest request,
            String computedFingerprint, String fingerprintKeyId, String fingerprintAlgorithm) {
        jdbcTemplate.update("""
                UPDATE supplier_bank_accounts
                SET account_fingerprint = ?,
                    fingerprint_key_id = ?,
                    fingerprint_algorithm = ?,
                    masked_account = ?,
                    bank_country = ?,
                    currency = ?,
                    evidence_reference = ?,
                    verification_status = 'PENDING',
                    created_by = ?,
                    verified_by = NULL,
                    verified_at = NULL,
                    activates_at = NULL,
                    account_version = account_version + 1
                WHERE tenant_id = ? AND id = ?
                """,
                computedFingerprint,
                fingerprintKeyId,
                fingerprintAlgorithm,
                request.maskedAccount(),
                request.bankCountry(),
                request.currency(),
                request.evidenceReference(),
                changedBy,
                tenantId,
                bankAccountId);
        return findBankAccountByIdForUpdate(tenantId, bankAccountId)
                .orElseThrow(() -> new IllegalStateException("Bank account disappeared during a locked update"));
    }
}
