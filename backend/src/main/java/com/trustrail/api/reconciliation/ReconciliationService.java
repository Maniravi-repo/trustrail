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

    @Transactional
    public Map<String, Object> requestRailReset(
            TenantActor actor, String rawRail, String reason, String evidenceRef) {
        tenantContext.setTenant(actor.tenantId());
        actor.requireAnyRole("ADMIN", "FINANCE");
        String rail = rawRail.trim().toUpperCase(java.util.Locale.ROOT);
        if (reason == null || reason.isBlank() || evidenceRef == null || evidenceRef.isBlank()) {
            throw new org.springframework.web.server.ResponseStatusException(
                    org.springframework.http.HttpStatus.BAD_REQUEST, "reason and evidenceRef are required");
        }
        ReconciliationRepository.FeedState state = repository.findFeedForUpdate(actor.tenantId(), rail)
                .orElseThrow(() -> new org.springframework.web.server.ResponseStatusException(
                        org.springframework.http.HttpStatus.NOT_FOUND, "Reconciliation rail not found"));
        if (!"FAILED".equals(state.feedHealth())) {
            throw new org.springframework.web.server.ResponseStatusException(
                    org.springframework.http.HttpStatus.CONFLICT, "Only FAILED reconciliation rails can be reset");
        }
        UUID requestId = repository.insertResetRequest(
                actor.tenantId(), rail, reason.trim(), evidenceRef.trim(), actor.userId());
        auditChainWriter.append(actor.tenantId(), actor.userId(),
                "RECONCILIATION_FEED_RESET_REQUESTED", "TENANT", actor.tenantId(),
                Map.of("requestId", requestId, "rail", rail,
                        "reason", reason.trim(), "evidenceRef", evidenceRef.trim()));
        return Map.of(
                "requestId", requestId,
                "rail", rail,
                "status", "PENDING_APPROVAL",
                "requestedBy", actor.userId(),
                "evidenceRef", evidenceRef.trim());
    }

    @Transactional
    public Map<String, Object> approveRailReset(
            TenantActor actor, String rawRail, UUID requestId, String decisionNote) {
        tenantContext.setTenant(actor.tenantId());
        actor.requireAnyRole("ADMIN", "FINANCE");
        String rail = rawRail.trim().toUpperCase(java.util.Locale.ROOT);
        Map<String, Object> req = repository.findResetRequestForUpdate(actor.tenantId(), rail, requestId)
                .orElseThrow(() -> new org.springframework.web.server.ResponseStatusException(
                        org.springframework.http.HttpStatus.NOT_FOUND, "Reset request not found"));
        if (!"PENDING_APPROVAL".equals(req.get("status"))) {
            throw new org.springframework.web.server.ResponseStatusException(
                    org.springframework.http.HttpStatus.CONFLICT, "Reset request is not pending approval");
        }
        UUID requestedBy = (UUID) req.get("requestedBy");
        if (actor.userId().equals(requestedBy)) {
            throw new org.springframework.web.server.ResponseStatusException(
                    org.springframework.http.HttpStatus.FORBIDDEN,
                    "A second distinct authenticated approver is required to reset a FAILED rail (F-22)");
        }
        repository.approveResetRequest(actor.tenantId(), requestId, actor.userId(),
                decisionNote == null ? "" : decisionNote.trim());
        repository.markFeedHealthy(actor.tenantId(), rail);
        auditChainWriter.append(actor.tenantId(), actor.userId(),
                "RECONCILIATION_FEED_RESET_APPROVED", "TENANT", actor.tenantId(),
                Map.of("requestId", requestId, "rail", rail,
                        "requestedBy", requestedBy, "approvedBy", actor.userId(),
                        "decisionNote", decisionNote == null ? "" : decisionNote.trim()));
        return Map.of(
                "requestId", requestId,
                "rail", rail,
                "status", "APPROVED",
                "feedHealth", "HEALTHY",
                "requestedBy", requestedBy,
                "approvedBy", actor.userId());
    }

    @Transactional
    public Map<String, Object> rejectRailReset(
            TenantActor actor, String rawRail, UUID requestId, String decisionNote) {
        tenantContext.setTenant(actor.tenantId());
        actor.requireAnyRole("ADMIN", "FINANCE");
        String rail = rawRail.trim().toUpperCase(java.util.Locale.ROOT);
        int updated = repository.rejectResetRequest(
                actor.tenantId(), rail, requestId, actor.userId(),
                decisionNote == null ? "" : decisionNote.trim());
        if (updated == 0) {
            throw new org.springframework.web.server.ResponseStatusException(
                    org.springframework.http.HttpStatus.NOT_FOUND, "Pending reset request not found");
        }
        auditChainWriter.append(actor.tenantId(), actor.userId(),
                "RECONCILIATION_FEED_RESET_REJECTED", "TENANT", actor.tenantId(),
                Map.of("requestId", requestId, "rail", rail,
                        "decisionNote", decisionNote == null ? "" : decisionNote.trim()));
        return Map.of("requestId", requestId, "rail", rail, "status", "REJECTED");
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
