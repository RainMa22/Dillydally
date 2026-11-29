package me.rainma22.dillydally.sslcert.certificategetter;

import java.io.IOException;
import java.net.URI;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.concurrent.atomic.AtomicReference;

import org.apache.commons.lang3.function.FailableSupplier;
import org.apache.commons.lang3.tuple.Pair;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.bouncycastle.operator.OperatorCreationException;

import me.rainma22.dillydally.conf.ConfBean;
import me.rainma22.dillydally.exceptions.DillyDallyException;
import me.rainma22.dillydally.exceptions.DillyDallyRuntimeException;
import me.rainma22.dillydally.exceptions.FailedToContactServerException;
import me.rainma22.dillydally.exceptions.UnsupportedCompletorTypeException;
import me.rainma22.dillydally.sslcert.ResponseConstants;
import me.rainma22.dillydally.sslcert.certificategetter.acme.ACMEAccount;
import me.rainma22.dillydally.sslcert.certificategetter.acme.ACMEClient;
import me.rainma22.dillydally.sslcert.certificategetter.acme.ACMEOrder;
import me.rainma22.dillydally.sslcert.challengecompletion.ChallengeCompletor;
import me.rainma22.dillydally.sslcert.challengecompletion.ChallengeCompletors;
import me.rainma22.dillydally.util.CertUtils;
import me.rainma22.dillydally.util.GenUtils;
import me.rainma22.dillydally.util.RetryUtils;
import static me.rainma22.dillydally.util.RetryUtils.withRetries;

/**
 * ACME-supporting certificate getter
 */
class ACMECertificateGetter2 implements CertificateGetterInterface {
        private static final Logger logger = LogManager.getLogger();
        private KeyPair acmeKeyPair;
        private ConfBean conf;

        private KeyPair sslKeyPair = null;
        private X509Certificate[] certs = null;
        private ACMEClient acmeClient = null;

        protected ACMECertificateGetter2() {
        }

        @Override
        public void setConf(ConfBean conf) {
                this.conf = conf;
        }

        @Override
        public void setACMEKeyPair(KeyPair kp) {
                acmeKeyPair = kp;
        }

        @Override
        public KeyPair getACMEKeyPair() {
                return acmeKeyPair;
        }

        @Override
        public void setCert(KeyPair sslKeyPair, X509Certificate[] certs) {
                this.sslKeyPair = sslKeyPair;
                this.certs = certs;
        }

        private <T, E extends Exception> T retryPassthroughWithMessage(FailableSupplier<T, E> supp,
                        Class<E> exceptionClass, String logMessage)
                        throws E {
                try {
                        return RetryUtils.withRetries(supp, exceptionClass);
                } catch (Exception e) {
                        logger.warn(logMessage);
                        throw e;
                }

        }

        private FailableSupplier<ACMEOrder, DillyDallyException> refreshOrderAndWaitRetry(ACMEAccount account,
                        AtomicReference<ACMEOrder> order, String statusToCheck) {
                return () -> {
                        if(statusToCheck.equals(order.get().status())){
                                logger.info("order already {}, returning", statusToCheck);
                                return order.get();
                        }
                        var pair = acmeClient.refreshOrder(account, order.get());
                        String status = pair.getLeft().status();
                        if (ResponseConstants.INVALID.equals(status)) {
                                throw new DillyDallyRuntimeException(
                                                "Unrecoverable, order status is invalid");
                        }
                        if (statusToCheck.equals(status)) {
                                return pair.getLeft();
                        }
                        logger.info(
                                        "waiting for order to be {}: current order status: {}",
                                        statusToCheck,
                                        status);
                        try {
                                Thread.sleep(pair.getRight()
                                                .orElse(Duration.ofSeconds(1)));
                        } catch (InterruptedException e) {
                                Thread.currentThread().interrupt();
                                throw new RuntimeException("Unexpected Interrupt", e);
                        }
                        throw new DillyDallyException("Retrying polling");
                };
        }

        private ACMEOrder getValidOrder(ACMEAccount account, KeyPair sslKeyPair) throws Exception {
                AtomicReference<ACMEOrder> order = new AtomicReference<>();
                try {
                        order.set(withRetries(() -> acmeClient
                                        .createOrder(account, certs),
                                        FailedToContactServerException.class));
                } catch (FailedToContactServerException e) {
                        logger.warn("Failed to contact server when creating an ACME Order");
                        throw e;
                }
                if (!ResponseConstants.VALID.equals(order.get().status())) {
                        order.set(getReadiedOrder(account, order.get()));
                        try {
                                var csr = GenUtils.genCSR(conf, sslKeyPair);
                                var finalizeOrder = withRetries(
                                                () -> acmeClient.sendFinalize(account, order.get(),
                                                                csr),
                                                DillyDallyException.class);
                                order.set(finalizeOrder.getLeft());
                                Duration waitDuration = finalizeOrder.getRight().orElse(Duration.ZERO);
                                Thread.sleep(waitDuration);
                        } catch (InterruptedException ie) {
                                Thread.currentThread().interrupt();
                                throw new RuntimeException("Unexpected Interrupt", ie);
                        } catch (OperatorCreationException | NoSuchAlgorithmException | IOException ex) {
                                logger.warn("Failed to generate CSR");
                                throw ex;
                        } catch (DillyDallyException e) {
                                logger.warn("failed to finalize order");
                                throw e;
                        }
                        // poll until order is valid
                        order.set(retryPassthroughWithMessage(refreshOrderAndWaitRetry(account, order,
                                        ResponseConstants.VALID), DillyDallyException.class,
                                        "Error while polling for order to be valid"));
                }

                return order.get();

        }

        private ACMEOrder getReadiedOrder(ACMEAccount account, ACMEOrder orderBase) throws Exception {
                List<AutoCloseable> cleanups = new ArrayList<>();
                AtomicReference<ACMEOrder> order = new AtomicReference<ACMEOrder>(orderBase);
                try {
                        if (!ResponseConstants.READY.equals(order.get().status())) {
                                ChallengeCompletor completor;
                                try {
                                        completor = ChallengeCompletors.fromConf(conf);
                                } catch (UnsupportedCompletorTypeException e) {
                                        logger.warn("Unsupported challenge completor type.");
                                        throw e;
                                }
                                for (String authzStr : order.get().authzURLs()) {
                                        var authz = retryPassthroughWithMessage(
                                                        () -> acmeClient.getAuthz(account, authzStr),
                                                        DillyDallyException.class,
                                                        "failed to get authz");
                                        if (!ResponseConstants.VALID.equals(authz.status())) {
                                                var http01Chal = authz.challenge().stream()
                                                                .filter(chal -> chal.getType()
                                                                                .equalsIgnoreCase(
                                                                                                "http-01"))
                                                                .findAny()
                                                                .orElseThrow(() -> new NoSuchElementException(
                                                                                "No http-01 challenge found"));
                                                cleanups.add(completor
                                                                .completeChallenge(
                                                                                http01Chal,
                                                                                acmeKeyPair));
                                                retryPassthroughWithMessage(() -> acmeClient.submitChallenge(account,
                                                                http01Chal.getUrl()),
                                                                DillyDallyException.class,
                                                                "failed to submit challenge");
                                        }
                                }
                                order.set(retryPassthroughWithMessage(refreshOrderAndWaitRetry(account, order,
                                                ResponseConstants.READY), DillyDallyException.class,
                                                "Exception while polling for order to be ready"));
                        }
                } finally {
                        cleanups.forEach(c -> {
                                try {
                                        c.close();
                                } catch (Exception e) {
                                        logger.warn(e);
                                }
                        });
                }
                return order.get();
        }

        @Override
        public Pair<KeyPair, X509Certificate[]> getCert() {
                boolean offline = false;
                try {
                        acmeClient = withRetries(() -> acmeClient != null ? acmeClient
                                        : ACMEClient.from(URI.create(conf.getServerUrl()), conf),
                                        DillyDallyException.class);
                } catch (DillyDallyException e) {
                        logger.warn("Failed to contact server");
                        logger.warn("Offine mode is ON");
                        logger.warn(e);
                        offline = true;
                }
                if (offline) {
                        return Pair.of(sslKeyPair, certs);
                } else {
                        ACMEAccount account;
                        KeyPair newKp = null;
                        try {
                                boolean shouldRenew = false;
                                try {
                                        shouldRenew = certs != null &&
                                                        withRetries(() -> acmeClient.shouldRenew(certs),
                                                                        FailedToContactServerException.class);
                                } catch (FailedToContactServerException e) {
                                        logger.warn("Failed to contact server for {} retr{}",
                                                        RetryUtils.getNRetries(),
                                                        RetryUtils.getNRetries() == 1 ? "y" : "ies");
                                        logger.warn(e);
                                        logger.warn("manually inspecting the cert chain to see if it needs renewal.");
                                }
                                if (!shouldRenew && (certs != null && !CertUtils.isCertExpired(certs, conf))) {
                                        logger.info("renewal not needed");
                                        logger.info("returning stored sslkey and certs");
                                        return Pair.of(sslKeyPair, certs);
                                }
                                logger.info("generating new SSL key pair to sign");
                                KeyPairGenerator gen;
                                try {
                                        gen = KeyPairGenerator.getInstance("RSA");
                                } catch (NoSuchAlgorithmException e) {
                                        throw new DillyDallyRuntimeException(e);
                                }
                                gen.initialize(2048);
                                newKp = gen.genKeyPair();
                                account = retryPassthroughWithMessage(
                                                () -> acmeClient.registerAccount(acmeKeyPair),
                                                FailedToContactServerException.class,
                                                "Failed to contact server when registering ACME account");
                                ACMEOrder order = getValidOrder(account, newKp);
                                certs = retryPassthroughWithMessage(
                                                () -> acmeClient.getCertificateChain(account, order),
                                                DillyDallyException.class,
                                                "failed to get the final certificate");
                                sslKeyPair = newKp;
                        } catch (Exception e) {
                                logger.warn(e);
                                logger.warn("returning stored sslKeyPair and cert");
                        }
                        return Pair.of(sslKeyPair, certs);
                }
        }

}
