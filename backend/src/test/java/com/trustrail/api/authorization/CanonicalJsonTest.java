package com.trustrail.api.authorization;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class CanonicalJsonTest {

    @Test
    void f25FoldsCommonInvoicePunctuationAndInvisibleChars() {
        String base = CanonicalJson.normalizeInvoiceReference("INV-001");
        assertEquals("inv001", base);
        assertEquals(base, CanonicalJson.normalizeInvoiceReference("INV/001"));
        assertEquals(base, CanonicalJson.normalizeInvoiceReference("inv_001"));
        assertEquals(base, CanonicalJson.normalizeInvoiceReference(" INV.001\u200B "));
        assertEquals(base, CanonicalJson.normalizeInvoiceReference("INV001"));
        assertTrue(CanonicalJson.hasSuspiciousInvoiceCharacters("INV\u200B001"));
    }
}
