package com.trustrail.api.policy;

import java.util.List;
import java.util.UUID;

public record PolicyEvaluationResult(
        String decision,
        List<String> reasonCodes,
        UUID policySetId,
        int policyVersion) {
}
