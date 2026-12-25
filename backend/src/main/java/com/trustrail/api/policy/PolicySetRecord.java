package com.trustrail.api.policy;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;

public record PolicySetRecord(
        UUID id,
        UUID tenantId,
        String name,
        int version,
        String status,
        Map<String, Object> rules,
        UUID createdBy,
        Instant createdAt) {

    public boolean booleanRule(String key, boolean defaultValue) {
        Object value = rules == null ? null : rules.get(key);
        return value instanceof Boolean flag ? flag : defaultValue;
    }

    public BigDecimal decimalRule(String key) {
        Object value = rules == null ? null : rules.get(key);
        if (value == null) {
            return null;
        }
        if (value instanceof BigDecimal decimal) {
            return decimal;
        }
        if (value instanceof Number number) {
            return new BigDecimal(number.toString());
        }
        if (value instanceof String text && !text.isBlank()) {
            return new BigDecimal(text.trim());
        }
        return null;
    }
}
