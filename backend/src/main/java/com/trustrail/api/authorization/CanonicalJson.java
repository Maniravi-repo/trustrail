package com.trustrail.api.authorization;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * Deterministic RFC 8785-style canonicalization and invoice normalization helpers
 * with domain-separated SHA-256 hashing.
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

    @SuppressWarnings("unchecked")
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

    public static String sha256Hex(String input) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(input.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (Exception exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }

    public static String hashPaymentEnvelope(ObjectMapper objectMapper, Map<String, Object> envelope) {
        return "sha256:" + sha256Hex(PAYMENT_DOMAIN_PREFIX + canonicalize(objectMapper, envelope));
    }

    /**
     * Normalizes an invoice reference using Unicode NFKC, stripping zero-width/invisible
     * format characters, trimming whitespace, and lowercasing in root locale.
     */
    public static String normalizeInvoiceReference(String raw) {
        if (raw == null) {
            return "";
        }
        String nfkc = Normalizer.normalize(raw, Normalizer.Form.NFKC);
        String stripped = nfkc.replaceAll("[\\p{Cf}\\p{Cc}]", "")
                .replaceAll("[\\u2010-\\u2015\\u2212]", "-")
                .replaceAll("[-/_.,\\s]+", "");
        return stripped.toLowerCase(java.util.Locale.ROOT);
    }

    /**
     * Detects suspicious Unicode formatting (zero-width chars) or non-ASCII confusable
     * characters in an invoice reference.
     */
    public static boolean hasSuspiciousInvoiceCharacters(String raw) {
        if (raw == null) {
            return false;
        }
        for (int i = 0; i < raw.length(); i++) {
            char ch = raw.charAt(i);
            int type = Character.getType(ch);
            if (type == Character.FORMAT || type == Character.CONTROL || ch > 127) {
                return true;
            }
        }
        return false;
    }
}
