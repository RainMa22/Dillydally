package me.rainma22.dillydally.util;

import static me.rainma22.dillydally.util.RetryUtils.withRetries;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;

import java.util.concurrent.atomic.AtomicInteger;

import org.apache.commons.lang3.function.FailableSupplier;
import org.junit.jupiter.api.Test;

public class testRetryUtil {

    @Test
    void testRetryOnce() {
        RetryUtils.setRetryPolicies(1);
        AtomicInteger nTried = new AtomicInteger(0);
        try {
            withRetries(new FailableSupplier<Void, UnsupportedOperationException>() {

                @Override
                public Void get() {
                    nTried.incrementAndGet();
                    throw new UnsupportedOperationException("Unimplemented method 'get'");
                }

            }, UnsupportedOperationException.class);
            fail("retry expected");
        } catch (UnsupportedOperationException expected) {
            assertEquals(1 + 1, nTried.get());
        }
    }


    @Test
    void testRetryTwice() {
        RetryUtils.setRetryPolicies(2);
        AtomicInteger nRetried = new AtomicInteger(0);
        try {
            withRetries(new FailableSupplier<Void, UnsupportedOperationException>() {

                @Override
                public Void get() {
                    nRetried.incrementAndGet();
                    throw new UnsupportedOperationException("Unimplemented method 'get'");
                }

            }, UnsupportedOperationException.class);
            fail("retry expected");
        } catch (UnsupportedOperationException expected) {
            assertEquals( 2 + 1, nRetried.get());
        }
    }
}
