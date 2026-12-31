package me.rainma22.dillydally;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import org.apache.commons.lang3.tuple.Pair;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsServer;

import me.rainma22.dillydally.conf.ConfBean;
import me.rainma22.dillydally.sslcert.certificategetter.CertificateGetterInterface;
import me.rainma22.dillydally.sslcert.io.CertificateGetterLoader;

class DillyDallyTest {

    static {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    @TempDir
    Path tempDir;

    private ConfBean createTempConf() {
        ConfBean conf = new ConfBean();
        conf.setHttpPort(0);
        conf.setHttpsPort(0);
        conf.setDomains(List.of("localhost"));
        conf.getSslCertificateConf().setPathToACMEPEM(tempDir.resolve("acme.pem").toString());
        conf.getSslCertificateConf().setPathToSSLKeyPEM(tempDir.resolve("key.pem").toString());
        conf.getSslCertificateConf().setPathToSSLCertPEM(tempDir.resolve("cert.pem").toString());
        return conf;
    }

    private static Pair<KeyPair, X509Certificate[]> generateSelfSigned(String cn, long serial) throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        KeyPair kp = gen.generateKeyPair();
        X500Name name = new X500Name("CN=" + cn);
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                name,
                BigInteger.valueOf(serial),
                Date.from(Instant.now().minus(Duration.ofMinutes(1))),
                Date.from(Instant.now().plus(Duration.ofDays(30))),
                name,
                kp.getPublic());
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA")
                .setProvider("BC")
                .build(kp.getPrivate());
        X509Certificate cert = new JcaX509CertificateConverter().getCertificate(builder.build(signer));
        return Pair.of(kp, new X509Certificate[] { cert });
    }

    private static class FakeCertGetter implements CertificateGetterInterface {
        boolean shouldRenewResult;
        Pair<KeyPair, X509Certificate[]> certPair;
        KeyPair acmeKeyPair;

        FakeCertGetter(boolean shouldRenewResult, Pair<KeyPair, X509Certificate[]> certPair) {
            this.shouldRenewResult = shouldRenewResult;
            this.certPair = certPair;
        }

        @Override
        public boolean shouldRenew() {
            return shouldRenewResult;
        }

        @Override
        public Pair<KeyPair, X509Certificate[]> getCert() {
            return certPair;
        }

        @Override
        public void setCert(KeyPair sslKeyPair, X509Certificate[] certs) {
            this.certPair = Pair.of(sslKeyPair, certs);
        }

        @Override
        public void setACMEKeyPair(KeyPair kp) {
            this.acmeKeyPair = kp;
        }

        @Override
        public KeyPair getACMEKeyPair() {
            return acmeKeyPair;
        }

        @Override
        public void setConf(ConfBean conf) {
            // no-op
        }
    }

    private static class FakeCertGetterLoader extends CertificateGetterLoader {
        final AtomicInteger loadCalls = new AtomicInteger();
        FakeCertGetter next;

        FakeCertGetterLoader(ConfBean conf, FakeCertGetter next) {
            super(conf);
            this.next = next;
        }

        @Override
        public CertificateGetterInterface loadCertGetter() {
            loadCalls.incrementAndGet();
            return next;
        }
    }

    @Test
    void shouldRenewLoadsCertGetterOnceWhenNull() {
        ConfBean conf = createTempConf();
        DillyDally dd = new DillyDally(conf);
        FakeCertGetter getter = new FakeCertGetter(true, null);
        FakeCertGetterLoader loader = new FakeCertGetterLoader(conf, getter);
        dd.certGetterLoader = loader;

        assertTrue(dd.shouldRenew());
        assertEquals(1, loader.loadCalls.get());
        assertSame(getter, dd.certGetter);

        getter.shouldRenewResult = false;
        assertFalse(dd.shouldRenew());
        assertEquals(1, loader.loadCalls.get());
    }

    @Test
    void shouldRenewUsesExistingCertGetterWithoutReloading() {
        ConfBean conf = createTempConf();
        DillyDally dd = new DillyDally(conf);
        FakeCertGetterLoader loader = new FakeCertGetterLoader(conf, new FakeCertGetter(true, null));
        dd.certGetterLoader = loader;
        dd.certGetter = new FakeCertGetter(false, null);

        assertFalse(dd.shouldRenew());
        assertEquals(0, loader.loadCalls.get());
    }

    @Test
    void refreshKeyManagerAddsNewAliasAndRetainsPreviousAlias() throws Exception {
        ConfBean conf = createTempConf();
        DillyDally dd = new DillyDally(conf);
        Pair<KeyPair, X509Certificate[]> cert1 = generateSelfSigned("first.local", 1L);
        Pair<KeyPair, X509Certificate[]> cert2 = generateSelfSigned("second.local", 2L);
        FakeCertGetterLoader loader = new FakeCertGetterLoader(conf, new FakeCertGetter(false, cert1));
        dd.certGetterLoader = loader;

        dd.refreshKeyManager();
        String firstAlias = dd.km.chooseEngineServerAlias("RSA", null, null);
        assertNotNull(firstAlias);
        assertEquals(1, dd.km.getKeyStore().size());
        assertEquals(BigInteger.valueOf(1L), dd.km.getCertificateChain(firstAlias)[0].getSerialNumber());

        loader.next = new FakeCertGetter(false, cert2);
        dd.refreshKeyManager();
        String secondAlias = dd.km.chooseEngineServerAlias("RSA", null, null);
        assertNotNull(secondAlias);
        assertNotEquals(firstAlias, secondAlias);
        assertEquals(2, dd.km.getKeyStore().size());
        assertEquals(BigInteger.valueOf(2L), dd.km.getCertificateChain(secondAlias)[0].getSerialNumber());
        // Previous alias remains accessible for in-flight handshakes
        assertEquals(BigInteger.valueOf(1L), dd.km.getCertificateChain(firstAlias)[0].getSerialNumber());
    }

    @Test
    void refreshKeyManagerEvictsOldestAliasBeyondMaxSize() throws Exception {
        ConfBean conf = createTempConf();
        DillyDally dd = new DillyDally(conf);
        FakeCertGetterLoader loader = new FakeCertGetterLoader(conf, null);
        dd.certGetterLoader = loader;

        loader.next = new FakeCertGetter(false, generateSelfSigned("one.local", 1L));
        dd.refreshKeyManager();
        String alias1 = dd.km.chooseEngineServerAlias("RSA", null, null);

        loader.next = new FakeCertGetter(false, generateSelfSigned("two.local", 2L));
        dd.refreshKeyManager();
        String alias2 = dd.km.chooseEngineServerAlias("RSA", null, null);

        loader.next = new FakeCertGetter(false, generateSelfSigned("three.local", 3L));
        dd.refreshKeyManager();
        String alias3 = dd.km.chooseEngineServerAlias("RSA", null, null);

        assertEquals(2, dd.km.getKeyStore().size());
        assertFalse(dd.km.getKeyStore().containsAlias(alias1));
        assertTrue(dd.km.getKeyStore().containsAlias(alias2));
        assertTrue(dd.km.getKeyStore().containsAlias(alias3));
        assertEquals(BigInteger.valueOf(3L), dd.km.getCertificateChain(alias3)[0].getSerialNumber());
    }

    @Test
    void createHttpsStartsServerAndAllowsLiveRefresh() throws Exception {
        ConfBean conf = createTempConf();
        DillyDally dd = new DillyDally(conf);
        Pair<KeyPair, X509Certificate[]> cert1 = generateSelfSigned("initial.local", 10L);
        Pair<KeyPair, X509Certificate[]> cert2 = generateSelfSigned("renewed.local", 20L);
        FakeCertGetterLoader loader = new FakeCertGetterLoader(conf, new FakeCertGetter(false, cert1));
        dd.certGetterLoader = loader;

        HttpsServer server = dd.createHttps();
        try {
            server.start();
            assertEquals(1, dd.km.getKeyStore().size());
            String initialAlias = dd.km.chooseEngineServerAlias("RSA", null, null);
            assertEquals(BigInteger.valueOf(10L), dd.km.getCertificateChain(initialAlias)[0].getSerialNumber());

            loader.next = new FakeCertGetter(false, cert2);
            dd.refreshKeyManager();
            String renewedAlias = dd.km.chooseEngineServerAlias("RSA", null, null);
            assertNotEquals(initialAlias, renewedAlias);
            assertEquals(BigInteger.valueOf(20L), dd.km.getCertificateChain(renewedAlias)[0].getSerialNumber());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void createHttpBindsAndStopsCleanly() throws Exception {
        ConfBean conf = createTempConf();
        DillyDally dd = new DillyDally(conf);

        HttpServer server = dd.createHttp();
        try {
            server.start();
            assertTrue(server.getAddress().getPort() > 0);
        } finally {
            server.stop(0);
        }
    }
}
