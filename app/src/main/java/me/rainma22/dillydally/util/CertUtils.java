package me.rainma22.dillydally.util;

import java.security.InvalidParameterException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;

import me.rainma22.dillydally.conf.ConfBean;
import static me.rainma22.dillydally.util.NullGuard.mustBeNotNull;
public class CertUtils {
    public static boolean isCertExpired(X509Certificate[] certChain, ConfBean conf) {
        mustBeNotNull(certChain, "certificate chain");
        mustBeNotNull(conf, "conf");
        if(certChain.length == 0) throw new InvalidParameterException("certificate chain cannot be empty");
        Date notAfter = certChain[0].getNotAfter();
        Date now = Date.from(Instant.now());
        return (notAfter.getTime() - now.getTime() < Duration
                .ofDays(conf.getSslCertificateConf().getRenewalThresholdInDays())
                .toMillis());
    }
}
