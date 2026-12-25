package com.trustrail.api.policy;

public interface PolicyEvaluator {
    PolicyEvaluationResult evaluate(PolicyEvaluationContext context);
}
