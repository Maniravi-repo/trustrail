package com.trustrail.gateway;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.Map;

import javax.net.ssl.SSLContext;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.lang.Nullable;
import org.springframework.stereotype.Component;

/**
 * Reference remote HSM/KMS adapter extending {@link ExternalKmsGatewaySigner}.
 * Activated when {@code trustrail.gateway.signing.provider=kms-http}.
 *
 * <p>Private key material never enters the gateway JVM heap. All signing
 * operations are delegated to a customer-controlled KMS/HSM signing service
 * over HTTPS (no redirects, optional mTLS client certificate). Runs
 * {@link #verifySelfTest()} at startup and fails closed if the remote key does
 * not match the configured Ed25519 public key.
 *
 * <p>Deployments calling AWS KMS, GCP Cloud KMS, Azure Managed HSM, or PKCS#11
 * natively should subclass {@link ExternalKmsGatewaySigner} directly using the
 * vendor SDK.
 */
@Component
@ConditionalOnProperty(name = "trustrail.gateway.signing.provider", havingValue = "kms-http")
public class HttpKmsGatewaySigner extends ExternalKmsGatewaySigner {

    private static final Duration TIMEOUT = Duration.ofSeconds(5);

    private final URI signUri;
    private final String bearerToken;
    private final ObjectMapper objectMapper;
    private final MtlsSslContextFactory mtlsFactory;
    private volatile HttpClient httpClient;
    private volatile SSLContext activeSslContext;

    @Autowired
    public HttpKmsGatewaySigner(
            ObjectMapper objectMapper,
            @Nullable MtlsSslContextFactory mtlsFactory,
            @Value("${trustrail.gateway.signing.kms-http.sign-url:}") String signUrl,
            @Value("${trustrail.gateway.signing.kms-http.bearer-token:}") String bearerToken,
            @Value("${trustrail.gateway.signing.kms-http.key-id:}") String keyId,
            @Value("${trustrail.gateway.signing.kms-http.public-key-x509-base64:}") String publicKeyX509Base64) {
        super(keyId, publicKeyX509Base64);
        this.objectMapper = objectMapper;
        this.mtlsFactory = mtlsFactory;
        this.bearerToken = bearerToken == null ? "" : bearerToken;
        this.signUri = HttpFinanceConnector.validateHttpsBaseUri(
                signUrl, "trustrail.gateway.signing.kms-http.sign-url");
        SSLContext ctx = (mtlsFactory != null && mtlsFactory.isEnabled()) ? mtlsFactory.currentContext() : null;
        this.activeSslContext = ctx;
        this.httpClient = buildClient(ctx);
        verifySelfTest();
    }

    @Override
    public String sign(byte[] payload) {
        try {
            String json = objectMapper.writeValueAsString(Map.of(
                    "keyId", keyId(),
                    "algorithm", "Ed25519",
                    "payloadBase64", Base64.getEncoder().encodeToString(payload)));
            HttpRequest.Builder req = HttpRequest.newBuilder(signUri)
                    .timeout(TIMEOUT)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8));
            if (!bearerToken.isBlank()) {
                req.header("Authorization", "Bearer " + bearerToken);
            }
            HttpResponse<String> response = clientForCurrentCert()
                    .send(req.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (response.statusCode() < 200 || response.statusCode() >= 300) {
                throw new IllegalStateException(
                        "Remote KMS/HSM signer returned HTTP " + response.statusCode() + " for keyId=" + keyId());
            }
            JsonNode node = objectMapper.readTree(response.body());
            String signature = node.path("signatureBase64Url").asText("");
            if (signature.isBlank()) {
                throw new IllegalStateException("Remote KMS/HSM signer returned blank signature");
            }
            return signature;
        } catch (IllegalStateException exception) {
            throw exception;
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted calling remote KMS/HSM signer", exception);
        } catch (Exception exception) {
            throw new IllegalStateException("Failed calling remote KMS/HSM signer for keyId=" + keyId(), exception);
        }
    }

    private HttpClient clientForCurrentCert() {
        if (mtlsFactory != null && mtlsFactory.isEnabled()) {
            SSLContext latest = mtlsFactory.currentContext();
            if (latest != activeSslContext) {
                synchronized (this) {
                    if (latest != activeSslContext) {
                        activeSslContext = latest;
                        httpClient = buildClient(latest);
                    }
                }
            }
        }
        return httpClient;
    }

    private static HttpClient buildClient(@Nullable SSLContext sslContext) {
        HttpClient.Builder builder = HttpClient.newBuilder()
                .connectTimeout(TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER);
        if (sslContext != null) {
            builder.sslContext(sslContext);
        }
        return builder.build();
    }
}
