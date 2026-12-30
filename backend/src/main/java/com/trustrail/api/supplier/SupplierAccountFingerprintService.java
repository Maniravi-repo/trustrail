package com.trustrail.api.supplier;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.Locale;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

/**
 * Server-side keyed HMAC-SHA256 supplier bank-account fingerprinting (F-12).
 *
 * <p>In production mode, callers MUST supply raw bank routing/account metadata
 * so TrustRail computes the keyed HMAC fingerprint server-side with the tenant's
 * managed HMAC key rather than trusting a caller-asserted hash string.
 */
@Service
public class SupplierAccountFingerprintService {

    public record ComputedFingerprint(String fingerprint, String keyId, String algorithm) { }

    private final byte[] hmacKeyBytes;
    private final String keyId;
    private final boolean productionMode;

    @Autowired
    public SupplierAccountFingerprintService(
            @Value("${trustrail.supplier.fingerprint-hmac-key:}") String hmacKey,
            @Value("${trustrail.supplier.fingerprint-key-id:supplier-hmac-v1}") String keyId,
            @Value("${trustrail.production-mode:false}") boolean productionMode) {
        this.hmacKeyBytes = (hmacKey == null || hmacKey.isBlank())
                ? null
                : hmacKey.getBytes(StandardCharsets.UTF_8);
        this.keyId = (keyId == null || keyId.isBlank()) ? "supplier-hmac-v1" : keyId.trim();
        this.productionMode = productionMode;
    }

    public ComputedFingerprint resolve(
            String callerFingerprint,
            String bankCountry,
            String currency,
            String routingCode,
            String accountNumber,
            String evidenceReference) {
        if (evidenceReference == null || evidenceReference.isBlank()) {
            throw new ResponseStatusException(
                    HttpStatus.UNPROCESSABLE_ENTITY, "evidenceReference is required for supplier bank accounts");
        }
        boolean hasRawAccount = accountNumber != null && !accountNumber.isBlank();
        if (hasRawAccount) {
            if (hmacKeyBytes == null || hmacKeyBytes.length < 16) {
                throw new ResponseStatusException(
                        HttpStatus.SERVICE_UNAVAILABLE,
                        "Server-side supplier HMAC key is not configured (failing closed)");
            }
            String canonical = String.join("|",
                    bankCountry.trim().toUpperCase(Locale.ROOT),
                    currency.trim().toUpperCase(Locale.ROOT),
                    routingCode == null ? "" : routingCode.trim().toUpperCase(Locale.ROOT),
                    accountNumber.trim().replaceAll("\\s+", ""));
            return new ComputedFingerprint(hmacSha256Hex(hmacKeyBytes, canonical), keyId, "HMAC-SHA-256");
        }
        if (productionMode) {
            throw new ResponseStatusException(
                    HttpStatus.UNPROCESSABLE_ENTITY,
                    "Production onboarding requires accountNumber for server-side HMAC-SHA-256 fingerprinting (F-12)");
        }
        if (callerFingerprint == null || callerFingerprint.isBlank()) {
            throw new ResponseStatusException(
                    HttpStatus.UNPROCESSABLE_ENTITY, "accountFingerprint or accountNumber is required");
        }
        return new ComputedFingerprint(callerFingerprint.trim(), "client-provided", "CLIENT_ASSERTED");
    }

    private static String hmacSha256Hex(byte[] key, String input) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return HexFormat.of().formatHex(mac.doFinal(input.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception exception) {
            throw new IllegalStateException("Could not compute supplier account HMAC-SHA256", exception);
        }
    }
}
