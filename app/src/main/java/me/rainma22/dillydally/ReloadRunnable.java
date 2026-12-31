package me.rainma22.dillydally;

import java.io.IOException;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.UnrecoverableKeyException;
import java.security.cert.CertificateException;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

public class ReloadRunnable implements Runnable {
    private static final Logger logger = LogManager.getLogger();
    private DillyDally dd;
    private boolean reloadFailed = false;

    public ReloadRunnable(DillyDally dd) {
        this.dd = dd;
    }

    public boolean isReloadFailed() {
        return reloadFailed;
    }

    @Override
    public void run() {
        try {
            if (dd.shouldRenew() || reloadFailed) {
                dd.refreshKeyManager();
                reloadFailed = false;
                logger.info("https server refreshed");
            }
        } catch (UnrecoverableKeyException | NoSuchAlgorithmException
                | CertificateException | KeyStoreException | IOException | RuntimeException e1) {
            logger.error("failed to refresh Https server", e1);
            reloadFailed = true;
        }
    }

}
