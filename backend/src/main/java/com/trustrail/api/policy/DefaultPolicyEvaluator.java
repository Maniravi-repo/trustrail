package com.trustrail.api.policy;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import com.trustrail.api.authorization.AuthorizationEvaluationRequest;
import com.trustrail.api.authorization.PaymentActionRequest;
import com.trustrail.api.mandate.MandateRecord;
import com.trustrail.api.supplier.BankAccountRecord;
import org.springframework.stereotype.Component;

@Component
public class DefaultPolicyEvaluator implements PolicyEvaluator {

    @Override
    public PolicyEvaluationResult evaluate(PolicyEvaluationContext context) {
        List<String> reasons = new ArrayList<>();
        AuthorizationEvaluationRequest request = context.request();
        PaymentActionRequest action = request.action();
        MandateRecord mandate = context.mandate();
        PolicySetRecord policy = context.activePolicySet();
        Instant now = context.evaluatedAt();

        if (!context.agentActive()) {
            reasons.add("AGENT_INACTIVE");
        }
        if (!context.integrationActive()) {
            reasons.add("INTEGRATION_NOT_REGISTERED");
        }
        if (context.integrationCircuitOpen()) {
            reasons.add("INTEGRATION_CIRCUIT_OPEN_UNKNOWN_RATE");
        }
        if (!"ACTIVE".equals(mandate.status())) {
            reasons.add("MANDATE_NOT_ACTIVE");
        }
        if (mandate.validFrom().isAfter(now)) {
            reasons.add("MANDATE_NOT_YET_VALID");
        }
        if (!mandate.expiresAt().isAfter(now)) {
            reasons.add("MANDATE_EXPIRED");
        }
        if (!mandate.agentId().equals(request.agentId())) {
            reasons.add("AGENT_NOT_AUTHORIZED_BY_MANDATE");
        }
        if (!"INVOICE_PAYMENT".equals(mandate.actionType().name())) {
            reasons.add("ACTION_TYPE_NOT_AUTHORIZED");
        }
        if (!mandate.allowedSupplierIds().contains(action.supplierId())) {
            reasons.add("SUPPLIER_NOT_AUTHORIZED_BY_MANDATE");
        }
        if (!context.supplierActive()) {
            reasons.add("SUPPLIER_INACTIVE");
        }

        BankAccountRecord account = context.bankAccount();
        if (account == null || !account.supplierId().equals(action.supplierId())) {
            reasons.add("BANK_ACCOUNT_SUPPLIER_MISMATCH");
        } else {
            if (!"ACTIVE".equals(account.status())) {
                reasons.add("BANK_ACCOUNT_INACTIVE");
            }
            if (!"VERIFIED".equals(account.verificationStatus())) {
                reasons.add("BANK_ACCOUNT_UNVERIFIED");
            } else if (account.activatesAt() != null && account.activatesAt().isAfter(now)) {
                reasons.add("BANK_ACCOUNT_IN_COOLING_OFF");
            }
            if (!action.currency().equals(account.currency())) {
                reasons.add("BANK_ACCOUNT_CURRENCY_MISMATCH");
            }
        }
        if (context.duplicateInvoiceExists()) {
            reasons.add("DUPLICATE_INVOICE_REFERENCE");
        }
        String normalizedInvoice = com.trustrail.api.authorization.CanonicalJson
                .normalizeInvoiceReference(action.invoiceReference());
        if (normalizedInvoice.isEmpty()) {
            reasons.add("INVALID_INVOICE_REFERENCE");
        }
        if (context.suspiciousInvoiceCharacters()) {
            reasons.add("SUSPICIOUS_INVOICE_CHARACTERS");
        }
        if (!mandate.currency().equals(action.currency())) {
            reasons.add("CURRENCY_NOT_AUTHORIZED");
        }
        if (action.amount().compareTo(mandate.maxPerTransaction()) > 0) {
            reasons.add("AMOUNT_EXCEEDS_PER_TRANSACTION_LIMIT");
        }
        if (action.amount().compareTo(mandate.maxAmount()) > 0) {
            reasons.add("AMOUNT_EXCEEDS_MANDATE_LIMIT");
        } else if ("ACTIVE".equals(mandate.status())
                && context.totalReservedAmount().add(action.amount()).compareTo(mandate.maxAmount()) > 0) {
            reasons.add("AMOUNT_EXCEEDS_REMAINING_MANDATE_LIMIT");
        }

        BigDecimal policyMaxPerTx = policy == null ? null : policy.decimalRule("maxPerTransaction");
        if (policyMaxPerTx != null && action.amount().compareTo(policyMaxPerTx) > 0) {
            reasons.add("AMOUNT_EXCEEDS_POLICY_LIMIT");
        }

        List<String> approvalReasons = new ArrayList<>();
        if (reasons.isEmpty()) {
            BigDecimal effectiveThreshold = effectiveHumanApprovalThreshold(mandate, policy);
            if (effectiveThreshold != null && action.amount().compareTo(effectiveThreshold) > 0) {
                approvalReasons.add("HUMAN_APPROVAL_REQUIRED");
            }
            BigDecimal dailyLimit = policy == null ? null : policy.decimalRule("supplierDailyLimit");
            if (dailyLimit != null && context.supplierRolling24hAmount().add(action.amount()).compareTo(dailyLimit) > 0) {
                approvalReasons.add("SUPPLIER_DAILY_VELOCITY_EXCEEDED");
            }
            BigDecimal weeklyLimit = policy == null ? null : policy.decimalRule("supplierWeeklyLimit");
            if (weeklyLimit != null && context.supplierRolling7dAmount().add(action.amount()).compareTo(weeklyLimit) > 0) {
                approvalReasons.add("SUPPLIER_WEEKLY_VELOCITY_EXCEEDED");
            }
        }

        UUID policySetId = policy == null ? null : policy.id();
        int policyVersion = policy == null ? 1 : policy.version();
        if (!reasons.isEmpty()) {
            List<String> denyReasons = reasons.stream()
                    .filter(code -> !"HUMAN_APPROVAL_REQUIRED".equals(code))
                    .toList();
            return new PolicyEvaluationResult("DENY", denyReasons, policySetId, policyVersion);
        }
        if (!approvalReasons.isEmpty()) {
            return new PolicyEvaluationResult("REQUIRE_APPROVAL", approvalReasons, policySetId, policyVersion);
        }
        return new PolicyEvaluationResult("ALLOW", List.of(), policySetId, policyVersion);
    }

    /**
     * Policy thresholds may tighten (lower) a mandate's humanApprovalAbove limit,
     * never loosen (raise) it above what the mandate principal authorized.
     */
    private static BigDecimal effectiveHumanApprovalThreshold(MandateRecord mandate, PolicySetRecord policy) {
        BigDecimal mandateThreshold = mandate.humanApprovalAbove();
        BigDecimal policyThreshold = policy == null ? null : policy.decimalRule("humanApprovalAbove");
        if (mandateThreshold == null) {
            return policyThreshold;
        }
        if (policyThreshold == null) {
            return mandateThreshold;
        }
        return policyThreshold.min(mandateThreshold);
    }
}
