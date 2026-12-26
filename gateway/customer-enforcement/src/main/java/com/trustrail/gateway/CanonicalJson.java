package com.trustrail.gateway;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * Mirrors TrustRail Cloud's TRUSTRAIL:PAYMENT:V1: canonical SHA-256 hashing so
 * the customer gateway independently recomputes the transaction hash from the
 * exact envelope fields instead of trusting a caller-supplied hash string.
 */
public final class CanonicalJson {

    public static final String PAYMENT_DOMAIN_PREFIX = "TRUSTRAIL:PAYMENT:V1:";

    private CanonicalJson() { }

    public static String canonicalize(ObjectMapper objectMapper, Object value) {
        try {
            return objectMapper.writeValueAsString(sortValue(value));
        } catch (JsonProcessingException exception) {
            throw new IllegalStateException("Could not serialize canonical JSON", exception);
        }
    }

    private static Object sortValue(Object value) {
        if (value instanceof Map<?, ?> map) {
            TreeMap<String, Object> sorted = new TreeMap<>();
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                sorted.put(String.valueOf(entry.getKey()), sortValue(entry.getValue()));
            }
            return sorted;
        }
        if (value instanceof List<?> list) {
            List<Object> items = new ArrayList<>(list.size());
            for (Object item : list) {
                items.add(sortValue(item));
            }
            return items;
        }
        return value;
    }

    public static String canonicalAmount(BigDecimal value) {
        return value == null ? null : value.stripTrailingZeros().toPlainString();
    }

    public static String hashPaymentEnvelope(ObjectMapper objectMapper, Map<String, Object> envelope) {
        String input = PAYMENT_DOMAIN_PREFIX + canonicalize(objectMapper, envelope);
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(input.getBytes(StandardCharsets.UTF_8));
            return "sha256:" + HexFormat.of().formatHex(digest);
        } catch (Exception exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }
}
