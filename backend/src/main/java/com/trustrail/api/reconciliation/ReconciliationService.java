package com.trustrail.api.reconciliation;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import com.trustrail.api.audit.AuditChainWriter;
import com.trustrail.api.security.SecurityIncidentService;
import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantContext;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class ReconciliationService {

    private final ReconciliationRepository repository;
    private final AuditChainWriter auditChainWriter;
    private final SecurityIncidentService incidentService;
    private final TenantContext tenantContext;

    public ReconciliationService(
            ReconciliationRepository repository,
            AuditChainWriter auditChainWriter,
            SecurityIncidentService incidentService,
            TenantContext tenantContext) {
        this.repository = repository;
        this.auditChainWriter = auditChainWriter;
        this.incidentService = incidentService;
        this.tenantContext = tenantContext;
    }

    @Transactional
    public ReconciliationBatchResponse ingestBankFeed(TenantActor actor, BankFeedBatchRequest batch) {
        tenantContext.setTenant(actor.tenantId());
        actor.requireAnyRole("ADMIN", "FINANCE");

        String rail = batch.rail().trim().toUpperCase(java.util.Locale.ROOT);
        Optional<ReconciliationRepository.FeedState> previousOpt = repository.findFeedForUpdate(actor.tenantId(), rail);

        // Balance completeness check: openingBalance + credits - debits == closingBalance.
        BigDecimal computedClosing = batch.openingBalance();
        boolean currenciesConsistent = true;
        for (BankFeedBatchRequest.BankFeedEntry entry : batch.entries()) {
            if (!batch.currency().equals(entry.currency())) {
                currenciesConsistent = false;
                continue;
            }
            if ("CREDIT".equals(entry.direction())) {
                computedClosing = computedClosing.add(entry.amount());
            } else {
                computedClosing = computedClosing.subtract(entry.amount());
            }
        }
        boolean balanceReconciled = currenciesConsistent
                && computedClosing.compareTo(batch.closingBalance()) == 0;
        boolean openingMatchesPrev = previousOpt.isEmpty()
                || previousOpt.get().lastClosingBalance() == null
                || batch.openingBalance().compareTo(previousOpt.get().lastClosingBalance()) == 0;
        boolean cursorContinuityOk = previousOpt.isEmpty()
                || previousOpt.get().lastCursor() == null
                || (batch.expectedPreviousCursor() != null
                        && previousOpt.get().lastCursor().equals(batch.expectedPreviousCursor()));
        balanceReconciled = balanceReconciled && openingMatchesPrev;

        int matched = 0;
        int unmatched = 0;
        int mismatched = 0;
        List<ReconciliationBatchResponse.EventSummary> createdEvents = new ArrayList<>();

        for (BankFeedBatchRequest.BankFeedEntry entry : batch.entries()) {
            if (!"DEBIT".equals(entry.direction())) {
                continue;
            }
            Optional<ReconciliationRepository.ExecutionMatch> matchOpt =
                    repository.findExecutionByReference(actor.tenantId(), entry.executionReference());

            String classification;
            UUID matchedDecisionId = null;
            String detail;
            if (matchOpt.isEmpty()) {
                classification = "UNMATCHED";
                detail = "Bank debit has no matching TrustRail authorized execution";
                unmatched++;
            } else {
                ReconciliationRepository.ExecutionMatch match = matchOpt.get();
                matchedDecisionId = match.decisionId();
                boolean amountOk = match.amount().compareTo(entry.amount()) == 0;
                boolean currencyOk = match.currency().equals(entry.currency());
                boolean beneficiaryOk = match.beneficiaryFingerprint() != null
                        && entry.beneficiaryFingerprint() != null
                        && match.beneficiaryFingerprint().equals(entry.beneficiaryFingerprint());
                if (amountOk && currencyOk && beneficiaryOk) {
                    classification = "MATCHED";
                    detail = "Exact match with authorized execution";
                    matched++;
                } else {
                    classification = "MISMATCHED";
                    detail = "Mismatch: amountOk=" + amountOk + ", currencyOk=" + currencyOk
                            + ", beneficiaryOk=" + beneficiaryOk;
                    mismatched++;
                }
            }

            UUID eventId = repository.insertEventIfAbsent(
                    actor.tenantId(), rail, entry.bankTxRef(), entry.beneficiaryFingerprint(),
                    entry.amount(), entry.currency(), classification, matchedDecisionId, detail, entry.occurredAt());
            if (eventId != null) {
                createdEvents.add(new ReconciliationBatchResponse.EventSummary(
                        eventId, entry.bankTxRef(), classification, matchedDecisionId, detail));
                if (!"MATCHED".equals(classification)) {
                    auditChainWriter.append(actor.tenantId(), actor.userId(),
                            "RECONCILIATION_" + classification + "_PAYOUT",
                            "RECONCILIATION_EVENT", eventId,
                            Map.of("rail", rail, "bankTxRef", entry.bankTxRef(),
                                    "amount", entry.amount().toPlainString(),
                                    "currency", entry.currency(), "detail", detail));
                    incidentService.recordIncidentWithAlert(
                            actor.tenantId(), "CRITICAL",
                            "RECONCILIATION_" + classification,
                            classification + " bank debit detected: " + entry.bankTxRef(),
                            detail, "RECONCILIATION_EVENT", eventId);
                }
            }
        }

        // Never auto-transition FAILED -> HEALTHY on a subsequent balanced batch.
        boolean previouslyFailed = previousOpt.isPresent() && "FAILED".equals(previousOpt.get().feedHealth());
        String feedHealth = (previouslyFailed || !balanceReconciled || !cursorContinuityOk || unmatched > 0 || mismatched > 0)
                ? "FAILED"
                : "HEALTHY";
        repository.upsertFeed(actor.tenantId(), rail, batch.currency(), batch.cursor(),
                batch.openingBalance(), batch.closingBalance(), feedHealth);

        if ("FAILED".equals(feedHealth)) {
            auditChainWriter.append(actor.tenantId(), actor.userId(),
                    "RECONCILIATION_FEED_FAILED", "TENANT", actor.tenantId(),
                    Map.of("rail", rail, "balanceReconciled", balanceReconciled,
                            "cursorContinuityOk", cursorContinuityOk,
                            "unmatched", unmatched, "mismatched", mismatched));
            if (!balanceReconciled || !cursorContinuityOk) {
                incidentService.recordIncidentWithAlert(
                        actor.tenantId(), "CRITICAL", "RECONCILIATION_FEED_INTEGRITY",
                        "Bank-feed integrity failure on rail " + rail,
                        "balanceReconciled=" + balanceReconciled + ", cursorContinuityOk=" + cursorContinuityOk,
                        "TENANT", actor.tenantId());
            }
        }

        return new ReconciliationBatchResponse(
                rail, feedHealth, batch.cursor(), balanceReconciled,
                matched, unmatched, mismatched, createdEvents);
    }

    @Transactional(readOnly = true)
    public Map<String, Object> status(TenantActor actor, int limit) {
        tenantContext.setTenant(actor.tenantId());
        actor.requireAnyRole("ADMIN", "FINANCE", "AUDITOR");
        return Map.of(
                "feeds", repository.listFeeds(actor.tenantId()),
                "events", repository.listEvents(actor.tenantId(), Math.min(Math.max(limit, 1), 200)));
    }
}
