package me.rainma22.dillydally.util;

import org.apache.commons.lang3.function.FailableSupplier;

public class RetryUtils {
    private static int nRetries = 0;

    public static void setRetryPolicies(int nRetries) {
        RetryUtils.nRetries = nRetries;
    };

    public static int getNRetries() {
        return nRetries;
    }

    public static <T, E extends Exception> T withRetries(FailableSupplier<T, E> supp, Class<E> exceptionClass)
            throws E {
        E exception = null;
        for (int i = 0; i <= nRetries;) {
            try {
                return supp.get();
            } catch (Exception e) {
                i++;
                if (exception != null)
                    e.addSuppressed(exception);
                if (exceptionClass.isInstance(e)) {
                    exception = exceptionClass.cast(e);
                } else {
                    throw e;
                }
            }
        }
        throw exception;
    }

}
