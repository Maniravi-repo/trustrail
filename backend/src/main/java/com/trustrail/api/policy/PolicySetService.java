package com.trustrail.api.policy;

import java.math.BigDecimal;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.trustrail.api.audit.AuditChainWriter;
import com.trustrail.api.security.TenantActor;
import com.trustrail.api.security.TenantContext;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class PolicySetService {

    private final PolicySetRepository repository;
    private final AuditChainWriter auditChainWriter;
    private final TenantContext tenantContext;

    public PolicySetService(
            PolicySetRepository repository,
            AuditChainWriter auditChainWriter,
            TenantContext tenantContext) {
        this.repository = repository;
        this.auditChainWriter = auditChainWriter;
        this.tenantContext = tenantContext;
    }

    @Transactional
    public PolicySetResponse create(TenantActor actor, PolicySetCreateRequest request) {
        tenantContext.setTenant(actor.tenantId());
        actor.requireAnyRole("ADMIN", "FINANCE");
        validateRules(request.rules());
        int version = repository.nextVersion(actor.tenantId(), request.name());
        PolicySetRecord created = repository.insert(
                actor.tenantId(), request.name(), version, request.rules(), actor.userId());
        auditChainWriter.append(actor.tenantId(), actor.userId(), "POLICY_SET_CREATED",
                "POLICY_SET", created.id(),
                Map.of("name", created.name(), "version", created.version()));
        return PolicySetResponse.from(created);
    }

    @Transactional(readOnly = true)
    public List<PolicySetResponse> list(TenantActor actor) {
        tenantContext.setTenant(actor.tenantId());
        actor.requireAnyRole("ADMIN", "FINANCE", "AUDITOR");
        return repository.list(actor.tenantId()).stream().map(PolicySetResponse::from).toList();
    }

    @Transactional
    public PolicySetResponse activate(TenantActor actor, UUID policyId) {
        tenantContext.setTenant(actor.tenantId());
        actor.requireAnyRole("ADMIN", "FINANCE");
        PolicySetRecord current = repository.findByIdForUpdate(actor.tenantId(), policyId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Policy set not found in tenant"));
        if ("ACTIVE".equals(current.status())) {
            return PolicySetResponse.from(current);
        }
        // F-14: Maker-checker enforcement — policy author cannot activate their own policy.
        if (current.createdBy().equals(actor.userId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN,
                    "A different authorized user must activate a policy set (maker-checker)");
        }
        repository.archiveActiveByName(actor.tenantId(), current.name());
        PolicySetRecord activated = repository.markActive(actor.tenantId(), policyId);
        auditChainWriter.append(actor.tenantId(), actor.userId(), "POLICY_SET_ACTIVATED",
                "POLICY_SET", activated.id(),
                Map.of("name", activated.name(), "version", activated.version()));
        return PolicySetResponse.from(activated);
    }

    private static void validateRules(Map<String, Object> rules) {
        for (String numericKey : List.of(
                "humanApprovalAbove", "maxPerTransaction", "supplierDailyLimit", "supplierWeeklyLimit")) {
            Object raw = rules.get(numericKey);
            if (raw == null) {
                continue;
            }
            try {
                BigDecimal value = new BigDecimal(raw.toString());
                if (value.compareTo(BigDecimal.ZERO) < 0) {
                    throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,
                            numericKey + " cannot be negative");
                }
            } catch (NumberFormatException exception) {
                throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY,
                        numericKey + " must be a valid decimal number");
            }
        }
    }
}
