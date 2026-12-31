package me.rainma22.dillydally;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.UnrecoverableKeyException;
import java.security.cert.CertificateException;

import org.junit.jupiter.api.Test;

import me.rainma22.dillydally.conf.ConfBean;

class ReloadRunnableTest {

    private static class FakeDillyDally extends DillyDally {
        boolean shouldRenewResult = false;
        RuntimeException shouldRenewException = null;
        Exception refreshException = null;
        int shouldRenewCalls = 0;
        int refreshCalls = 0;

        FakeDillyDally() {
            super(new ConfBean());
        }

        @Override
        public boolean shouldRenew() {
            shouldRenewCalls++;
            if (shouldRenewException != null) {
                throw shouldRenewException;
            }
            return shouldRenewResult;
        }

        @Override
        public void refreshKeyManager() throws NoSuchAlgorithmException, CertificateException,
                KeyStoreException, IOException, UnrecoverableKeyException {
            refreshCalls++;
            if (refreshException != null) {
                if (refreshException instanceof IOException e) {
                    throw e;
                }
                if (refreshException instanceof CertificateException e) {
                    throw e;
                }
                if (refreshException instanceof KeyStoreException e) {
                    throw e;
                }
                if (refreshException instanceof NoSuchAlgorithmException e) {
                    throw e;
                }
                if (refreshException instanceof UnrecoverableKeyException e) {
                    throw e;
                }
                if (refreshException instanceof RuntimeException e) {
                    throw e;
                }
                throw new AssertionError("Unexpected exception type: " + refreshException.getClass());
            }
        }
    }

    @Test
    void doesNotRefreshWhenShouldRenewIsFalse() {
        FakeDillyDally dd = new FakeDillyDally();
        dd.shouldRenewResult = false;
        ReloadRunnable runnable = new ReloadRunnable(dd);

        runnable.run();

        assertEquals(1, dd.shouldRenewCalls);
        assertEquals(0, dd.refreshCalls);
        assertFalse(runnable.isReloadFailed());
    }

    @Test
    void refreshesWhenShouldRenewIsTrue() {
        FakeDillyDally dd = new FakeDillyDally();
        dd.shouldRenewResult = true;
        ReloadRunnable runnable = new ReloadRunnable(dd);

        runnable.run();

        assertEquals(1, dd.shouldRenewCalls);
        assertEquals(1, dd.refreshCalls);
        assertFalse(runnable.isReloadFailed());
    }

    @Test
    void setsReloadFailedWhenShouldRenewThrows() {
        FakeDillyDally dd = new FakeDillyDally();
        dd.shouldRenewException = new RuntimeException("check failed");
        ReloadRunnable runnable = new ReloadRunnable(dd);

        runnable.run();

        assertEquals(1, dd.shouldRenewCalls);
        assertEquals(0, dd.refreshCalls);
        assertTrue(runnable.isReloadFailed());
    }

    @Test
    void setsReloadFailedWhenRefreshThrowsIOException() {
        FakeDillyDally dd = new FakeDillyDally();
        dd.shouldRenewResult = true;
        dd.refreshException = new IOException("disk error");
        ReloadRunnable runnable = new ReloadRunnable(dd);

        runnable.run();

        assertEquals(1, dd.refreshCalls);
        assertTrue(runnable.isReloadFailed());
    }

    @Test
    void setsReloadFailedWhenRefreshThrowsCertificateOrKeyException() {
        Exception[] exceptions = {
                new UnrecoverableKeyException("unrecoverable"),
                new NoSuchAlgorithmException("no algo"),
                new CertificateException("bad cert"),
                new KeyStoreException("bad keystore"),
                new RuntimeException("unexpected")
        };

        for (Exception ex : exceptions) {
            FakeDillyDally dd = new FakeDillyDally();
            dd.shouldRenewResult = true;
            dd.refreshException = ex;
            ReloadRunnable runnable = new ReloadRunnable(dd);

            runnable.run();

            assertEquals(1, dd.refreshCalls, "expected refresh call for " + ex.getClass().getSimpleName());
            assertTrue(runnable.isReloadFailed(), "expected reloadFailed=true for " + ex.getClass().getSimpleName());
        }
    }

    @Test
    void retriesRefreshWhenReloadFailedEvenIfShouldRenewIsFalseAndClearsFlagOnSuccess() {
        FakeDillyDally dd = new FakeDillyDally();
        dd.shouldRenewResult = true;
        dd.refreshException = new IOException("temporary failure");
        ReloadRunnable runnable = new ReloadRunnable(dd);

        runnable.run();
        assertTrue(runnable.isReloadFailed());
        assertEquals(1, dd.refreshCalls);

        dd.shouldRenewResult = false;
        dd.refreshException = null;

        runnable.run();
        assertEquals(2, dd.refreshCalls);
        assertFalse(runnable.isReloadFailed());
    }

    @Test
    void keepsReloadFailedTrueWhenRetryFails() {
        FakeDillyDally dd = new FakeDillyDally();
        dd.shouldRenewResult = true;
        dd.refreshException = new IOException("first failure");
        ReloadRunnable runnable = new ReloadRunnable(dd);

        runnable.run();
        assertTrue(runnable.isReloadFailed());

        dd.shouldRenewResult = false;
        dd.refreshException = new IOException("second failure");

        runnable.run();
        assertEquals(2, dd.refreshCalls);
        assertTrue(runnable.isReloadFailed());
    }
}
