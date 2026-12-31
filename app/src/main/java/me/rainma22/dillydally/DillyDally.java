package me.rainma22.dillydally;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.security.KeyManagementException;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.UnrecoverableKeyException;
import java.security.cert.CertificateException;
import java.util.UUID;
import java.util.concurrent.Executors;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManagerFactory;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;

import me.rainma22.dillydally.conf.ConfBean;
import me.rainma22.dillydally.exceptions.DillyDallyRuntimeException;
import me.rainma22.dillydally.ssl.SyncedKeyManager;
import me.rainma22.dillydally.sslcert.certificategetter.CertificateGetterInterface;
import me.rainma22.dillydally.sslcert.io.CertificateGetterLoader;
import me.rainma22.dillydally.sslcert.io.CertificateGetterSaver;
import me.rainma22.dillydally.util.LazyConstant;

public class DillyDally {
    private final class DDHttpsConfigurator extends HttpsConfigurator {
        private DDHttpsConfigurator(SSLContext context) {
            super(context);
        }

        public void configure(HttpsParameters params) {
            try {
                // Initialise the SSL context
                SSLEngine engine = sslEngineSupply.get();
                params.setNeedClientAuth(false);
                params.setCipherSuites(engine.getEnabledCipherSuites());
                params.setProtocols(engine.getEnabledProtocols());

                // Get the default parameters
                SSLParameters defaultSSLParameters = getSSLContext().getDefaultSSLParameters();
                params.setSSLParameters(defaultSSLParameters);
            } catch (Exception ex) {
                LOGGER.error("Failed to create HTTPS port");
                LOGGER.error(ex);
            }
        }
    }

    private static final Logger LOGGER = LogManager.getLogger();
    private static final int BACKLOG = 8192;
    private LazyConstant<SSLEngine> sslEngineSupply = new LazyConstant<>(() -> {
        try {
            return SSLContext.getDefault().createSSLEngine();
        } catch (NoSuchAlgorithmException e) {
            throw new DillyDallyRuntimeException(e);
        }
    });
    private ConfBean conf;
    private CertificateGetterLoader certGetterLoader;
    private CertificateGetterInterface certGetter = null;
    private SyncedKeyManager km = new SyncedKeyManager();

    public DillyDally(ConfBean conf) {
        this.conf = conf;
        certGetterLoader = new CertificateGetterLoader(conf);
    }

    private void loadKeys(String alias)
            throws NoSuchAlgorithmException, CertificateException, IOException, KeyStoreException,
            UnrecoverableKeyException, IllegalArgumentException {
        LOGGER.info("loading keys");
        certGetter = certGetterLoader.loadCertGetter();
        var finalState = certGetter.getCert();
        var kp = finalState.getLeft();
        LOGGER.info("kp: " + kp.toString());
        var certs = finalState.getRight();
        LOGGER.info("kp: " + certs);
        km.addEntry(alias, kp.getPrivate(), certs);
        try {
            new CertificateGetterSaver(conf).SaveToFile(certGetter);
        } catch (IOException e) {
            LOGGER.warn("failed to save gotten certificate", e);
        }
        LOGGER.info("finished loading keyStore");
    }

    public HttpServer createHttp() throws IOException {
        LOGGER.info("Creating Http Server");
        HttpServer server = HttpServer.create(new InetSocketAddress(conf.getHttpPort()), BACKLOG);
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        LOGGER.info("Http Server Created");
        return server;
    }

    public HttpsServer createHttps()
            throws NoSuchAlgorithmException, CertificateException, IOException, KeyStoreException,
            UnrecoverableKeyException, KeyManagementException {
        LOGGER.info("Creating Https Server");
        String newAlias = UUID.randomUUID().toString();
        loadKeys(newAlias);
        SSLContext ctx = SSLContext.getInstance("TLS");
        // Set up the trust manager factory
        TrustManagerFactory tmf = TrustManagerFactory.getInstance("SunX509");
        tmf.init(km.getKeyStore());
        ctx.init(new KeyManager[] { km }, tmf.getTrustManagers(), null);
        var configurator = new DDHttpsConfigurator(ctx);
        LOGGER.info("Loaded Https SSL Context");

        HttpsServer server = HttpsServer.create(new InetSocketAddress(conf.getHttpsPort()), BACKLOG);
        server.setHttpsConfigurator(configurator);
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        LOGGER.info("Https Server Created");
        return server;
    }

    public void refreshKeyManager() throws NoSuchAlgorithmException, CertificateException, KeyStoreException,
            IOException, UnrecoverableKeyException {
        String newAlias = UUID.randomUUID().toString();
        loadKeys(newAlias);
    }

    public boolean shouldRenew() {
        if (certGetter == null) {
            certGetter = certGetterLoader.loadCertGetter();
        }
        return certGetter.shouldRenew();
    }

}
