package com.trustrail.gateway;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Instant;
import javax.net.ssl.SSLContext;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class MtlsSslContextFactoryTest {

    @TempDir
    Path tempDir;

    @Test
    void loadsValidPkcs12HotReloadsOnRotationAndFailsClosedOnMissingOrBadPassword() throws Exception {
        Path keyStore1 = tempDir.resolve("client-1.p12");
        Path trustStore = tempDir.resolve("trust.p12");
        Path certFile = tempDir.resolve("client-1.cer");
        String password = "changeit-test-2026";

        runKeytool("-genkeypair", "-alias", "gw-client", "-keyalg", "RSA", "-keysize", "2048",
                "-validity", "30", "-dname", "CN=trustrail-gw-1",
                "-storetype", "PKCS12", "-keystore", keyStore1.toString(),
                "-storepass", password, "-keypass", password);
        runKeytool("-exportcert", "-alias", "gw-client", "-keystore", keyStore1.toString(),
                "-storepass", password, "-file", certFile.toString());
        runKeytool("-importcert", "-noprompt", "-alias", "gw-ca", "-file", certFile.toString(),
                "-storetype", "PKCS12", "-keystore", trustStore.toString(),
                "-storepass", password);

        // 1. Valid keystore & truststore produces TLSv1.3 SSLContext.
        MtlsSslContextFactory factory = new MtlsSslContextFactory(
                true, keyStore1.toString(), password, trustStore.toString(), password);
        assertTrue(factory.isEnabled());
        SSLContext firstCtx = factory.currentContext();
        assertNotNull(firstCtx);
        assertEquals("TLSv1.3", firstCtx.getProtocol());

        // 2. Rotate keystore on disk and bump mtime -> transparently reloads a NEW SSLContext.
        Path keyStore2 = tempDir.resolve("client-2.p12");
        runKeytool("-genkeypair", "-alias", "gw-client", "-keyalg", "RSA", "-keysize", "2048",
                "-validity", "30", "-dname", "CN=trustrail-gw-2",
                "-storetype", "PKCS12", "-keystore", keyStore2.toString(),
                "-storepass", password, "-keypass", password);
        Files.copy(keyStore2, keyStore1, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        Files.setLastModifiedTime(keyStore1, FileTime.from(Instant.now().plusSeconds(10)));
        SSLContext rotatedCtx = factory.currentContext();
        assertNotNull(rotatedCtx);
        assertNotSame(firstCtx, rotatedCtx);

        // 3. Missing file fails closed.
        assertThrows(IllegalStateException.class, () -> new MtlsSslContextFactory(
                true, tempDir.resolve("missing.p12").toString(), password, trustStore.toString(), password));

        // 4. Wrong password fails closed.
        assertThrows(IllegalStateException.class, () -> new MtlsSslContextFactory(
                true, keyStore1.toString(), "wrong-pass", trustStore.toString(), password));
    }

    private static void runKeytool(String... args) throws Exception {
        String keytool = Path.of(System.getProperty("java.home"), "bin", "keytool").toString();
        String[] cmd = new String[args.length + 1];
        cmd[0] = keytool;
        System.arraycopy(args, 0, cmd, 1, args.length);
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        String out = new String(p.getInputStream().readAllBytes());
        int exit = p.waitFor();
        assertEquals(0, exit, "keytool failed: " + out);
    }
}
