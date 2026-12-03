package me.rainma22.dillydally.sslcert;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

import org.apache.commons.lang3.tuple.Pair;
import org.json.JSONObject;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;

import com.sun.net.httpserver.HttpServer;

import me.rainma22.dillydally.builder.DillyDallyHttpClient;
import me.rainma22.dillydally.conf.ConfBean;
import me.rainma22.dillydally.config.PebbleConfigBean;
import me.rainma22.dillydally.config.PebbleConfigBean.PebbleBean;
import me.rainma22.dillydally.sslcert.certificategetter.CertificateGetterFactory;
import me.rainma22.dillydally.sslcert.certificategetter.CertificateGetterInterface;
import me.rainma22.dillydally.sslcert.challengecompletion.ChallengeCompletors;
import me.rainma22.dillydally.util.RetryUtils;

@Tag("integration")
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
public class testIntegration {
    private static final int HTTP_PORT = 8082;
    private static final int PEBBLE_STARTUP_TIMEOUT_MS = 10_000;

    private static Process pebbleProcess = null;
    private static Path dirPath = null;
    private static HttpServer httpServer = null;
    private static ConfBean conf = null;
    private static PebbleBean pebbleBean = null;

    // Shared across ordered tests to exercise initial issuance, skip-renewal, and renewal
    private static CertificateGetterInterface certGetter = null;
    private static Pair<KeyPair, X509Certificate[]> initialCert = null;

    public static void checkPebble() {
        try {
            Process p = new ProcessBuilder("pebble", "-h").start();
            p.waitFor(5, TimeUnit.SECONDS);
            p.destroyForcibly();
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            fail("pebble does not exist in PATH!", e);
        }
    }

    public static Path setupTemporaryFiles(PebbleConfigBean pebbleConf) {
        try {
            Path configDir = Files.createTempDirectory("Dillydally_testing");
            Path configPath = configDir.resolve("pebble-conf.json");
            Path certPath = configDir.resolve("cert.pem");
            Path privateKeyPath = configDir.resolve("key.pem");
            Path caCertPath = configDir.resolve("pebble.minica.pem");

            Files.write(configPath, pebbleConf.toJson().toString().getBytes(StandardCharsets.UTF_8));
            try (InputStream certInputStream = testIntegration.class.getResourceAsStream("/cert.pem");
                    InputStream keyInputStream = testIntegration.class.getResourceAsStream("/key.pem");
                    InputStream caCertInputStream = testIntegration.class.getResourceAsStream("/pebble.minica.pem")) {
                Files.copy(certInputStream, certPath);
                Files.copy(keyInputStream, privateKeyPath);
                Files.copy(caCertInputStream, caCertPath);
            }

            return configDir;
        } catch (IOException e) {
            fail(e);
        }
        return null;
    }

    private static void waitForPebbleReady(String listenAddress) {
        String[] parts = listenAddress.split(":");
        String host = parts[0];
        int port = Integer.parseInt(parts[1]);
        long deadline = System.currentTimeMillis() + PEBBLE_STARTUP_TIMEOUT_MS;

        while (System.currentTimeMillis() < deadline) {
            if (pebbleProcess != null && !pebbleProcess.isAlive()) {
                fail("Pebble exited prematurely with code: " + pebbleProcess.exitValue());
            }
            try (Socket socket = new Socket(host, port)) {
                return;
            } catch (IOException ignored) {
                try {
                    Thread.sleep(100);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    fail("Interrupted while waiting for Pebble to start", ie);
                }
            }
        }
        fail("Timed out waiting for Pebble to listen on " + listenAddress);
    }

    private static PebbleConfigBean createPebbleConfig(long defaultValiditySeconds) {
        PebbleConfigBean pebbleConfig = new PebbleConfigBean();
        PebbleBean pebbleBean = new PebbleBean();
        pebbleBean.setHttpPort(HTTP_PORT);
        pebbleBean.getProfiles().get("default").setValidityPeriod(defaultValiditySeconds);
        pebbleConfig.setPebble(pebbleBean);
        return pebbleConfig;
    }

    private static void startPebble(PebbleConfigBean pebbleConfig) {
        stopPebble();
        try {
            Files.write(dirPath.resolve("pebble-conf.json"),
                    pebbleConfig.toJson().toString().getBytes(StandardCharsets.UTF_8));
        } catch (IOException e) {
            fail("Failed to write pebble-conf.json", e);
        }
        // Launch Pebble inside the temp dir so relative cert.pem/key.pem paths resolve
        ProcessBuilder pebbleProcBuilder = new ProcessBuilder(
                "pebble", "-config", dirPath.resolve("pebble-conf.json").toAbsolutePath().toString())
                .directory(dirPath.toFile())
                .inheritIO();
        try {
            pebbleProcess = pebbleProcBuilder.start();
        } catch (IOException e) {
            fail(e);
        }
        waitForPebbleReady(pebbleConfig.getPebble().getListenAddress());
    }

    private static void stopPebble() {
        if (pebbleProcess != null) {
            pebbleProcess.destroyForcibly();
            try {
                pebbleProcess.waitFor(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            pebbleProcess = null;
        }
    }

    @BeforeAll
    public static void beforeAll() {
        checkPebble();

        // Start Pebble with normal 90-day (7776000s) default validity
        PebbleConfigBean pebbleConfig = createPebbleConfig(7_776_000L);
        pebbleBean = pebbleConfig.getPebble();

        dirPath = setupTemporaryFiles(pebbleConfig);
        if (dirPath == null) {
            fail("Directory not set up properly");
        }

        // Configure DillyDally to point at Pebble's ACME directory and trust Pebble's test CA
        conf = new ConfBean();
        conf.setHttpPort(HTTP_PORT);
        conf.setServerUrl("https://" + pebbleBean.getListenAddress() + "/dir");
        conf.setExtraCaCerts(List.of(dirPath.resolve("pebble.minica.pem").toAbsolutePath().toString()));
        RetryUtils.setRetryPolicies(conf.getSslCertificateConf().getnPollingRetries());

        // Start the local HTTP server so HandlerBasedCompletor can serve /.well-known/acme-challenge/*
        try {
            httpServer = HttpServer.create(new InetSocketAddress(HTTP_PORT), 0);
            httpServer.start();
            ChallengeCompletors.setHttpServer(httpServer);
        } catch (IOException e) {
            fail("Failed to start local HTTP server for HTTP-01 challenges", e);
        }

        startPebble(pebbleConfig);
    }

    @Test
    @Order(1)
    public void testInitialACMEIssuance() {
        // Build the getter via CertificateGetterFactory using the configured ConfBean
        certGetter = new CertificateGetterFactory()
                .ofConf(conf)
                .get();

        // Drives full ACME lifecycle: directory/nonce -> registerAccount -> createOrder
        // -> HTTP-01 challenge -> finalize CSR -> poll VALID -> download cert chain
        initialCert = certGetter.getCert();

        assertNotNull(initialCert, "getCert() should return a keypair and certificate chain");
        assertNotNull(initialCert.getLeft(), "SSL KeyPair should not be null");
        assertNotNull(initialCert.getRight(), "Certificate chain should not be null");
        assertTrue(initialCert.getRight().length > 0, "Certificate chain should not be empty");

        X509Certificate leaf = initialCert.getRight()[0];
        assertEquals(initialCert.getLeft().getPublic(), leaf.getPublicKey(),
                "Issued leaf certificate public key should match generated SSL KeyPair");
    }

    @Test
    @Order(2)
    public void testSkipsRenewalWhenCertificateIsValid() {
        assertNotNull(certGetter, "Initial issuance test must run first");
        assertNotNull(initialCert, "Initial certificate must exist");

        // With default 5-day renewal threshold and Pebble's 90-day cert, renewal should be skipped
        Pair<KeyPair, X509Certificate[]> result = certGetter.getCert();

        assertNotNull(result);
        assertEquals(initialCert.getLeft().getPublic(), result.getLeft().getPublic(),
                "SSL KeyPair should not rotate when renewal is skipped");
        assertArrayEquals(initialCert.getRight(), result.getRight(),
                "Certificate chain should be unchanged when renewal is not needed");
    }

    private static void setPebbleARIWindow(X509Certificate cert, Instant start, Instant end) {
        try {
            String pem = "-----BEGIN CERTIFICATE-----\n"
                    + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.UTF_8))
                            .encodeToString(cert.getEncoded())
                    + "\n-----END CERTIFICATE-----\n";

            String ariJson = new JSONObject()
                    .put("suggestedWindow", new JSONObject()
                            .put("start", DateTimeFormatter.ISO_INSTANT.format(start))
                            .put("end", DateTimeFormatter.ISO_INSTANT.format(end)))
                    .toString();

            String body = new JSONObject()
                    .put("Certificate", pem)
                    .put("ARIResponse", ariJson)
                    .toString();

            HttpClient client = DillyDallyHttpClient.newBuilder(Optional.of(conf)).build();
            HttpRequest req = HttpRequest.newBuilder(
                    URI.create("https://" + pebbleBean.getManagementListenAddress() + "/set-renewal-info/"))
                    .header("Content-Type", "application/json")
                    .POST(BodyPublishers.ofString(body))
                    .build();
            HttpResponse<String> res = client.send(req, BodyHandlers.ofString());
            assertEquals(200, res.statusCode(),
                    "Pebble /set-renewal-info/ failed: " + res.body());
        } catch (CertificateEncodingException | IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            fail("Failed to override Pebble ARI window", e);
        }
    }

    @Test
    @Order(3)
    public void testRenewalAndKeyRotation() {
        assertNotNull(certGetter, "Initial issuance test must run first");
        assertNotNull(initialCert, "Initial certificate must exist");

        // Disable local expiry threshold so renewal is driven purely by Pebble's ARI suggestedWindow
        conf.getSslCertificateConf().setRenewalThresholdInDays(0);

        // Override Pebble's ARI window for the issued cert so now falls inside [start, end]
        Instant now = Instant.now();
        setPebbleARIWindow(initialCert.getRight()[0], now.minusSeconds(60), now.plusSeconds(60));

        // Re-create getter via factory with the existing ACME account key and issued cert/key
        CertificateGetterInterface renewalGetter = new CertificateGetterFactory()
                .ofConf(conf)
                .withACMEKeyPair(certGetter.getACMEKeyPair())
                .withCertificate(initialCert.getLeft(), initialCert.getRight())
                .get();

        Pair<KeyPair, X509Certificate[]> renewedCert = renewalGetter.getCert();

        assertNotNull(renewedCert);
        assertNotNull(renewedCert.getLeft(), "Renewed SSL KeyPair should not be null");
        assertNotNull(renewedCert.getRight(), "Renewed certificate chain should not be null");
        assertTrue(renewedCert.getRight().length > 0, "Renewed certificate chain should not be empty");

        // Verify SSL key rotation occurred and the new leaf cert matches the new keypair
        assertNotEquals(initialCert.getLeft().getPublic(), renewedCert.getLeft().getPublic(),
                "SSL KeyPair should be rotated on renewal");

        X509Certificate oldLeaf = initialCert.getRight()[0];
        X509Certificate newLeaf = renewedCert.getRight()[0];
        assertNotEquals(oldLeaf.getSerialNumber(), newLeaf.getSerialNumber(),
                "Renewed certificate should have a new serial number");
        assertEquals(renewedCert.getLeft().getPublic(), newLeaf.getPublicKey(),
                "Renewed leaf certificate public key should match the rotated SSL KeyPair");
    }

    @AfterAll
    public static void afterAll() {
        ChallengeCompletors.setHttpServer(null);
        if (httpServer != null) {
            httpServer.stop(0);
            httpServer = null;
        }
        stopPebble();
        if (dirPath != null) {
            // Delete children before parent directories
            try (var stream = Files.walk(dirPath)) {
                stream.sorted(Comparator.reverseOrder()).forEach(path -> {
                    try {
                        Files.deleteIfExists(path);
                    } catch (IOException e) {
                        fail(e);
                    }
                });
            } catch (IOException ie) {
                fail(ie);
            }
        }
    }
}
