package app.cryptopigeon.nativeclient;

import org.junit.Test;

import java.io.IOException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.Assert.*;

public final class DeviceKeyStoreTimeoutTest {
    @Test public void stalledStrongBoxDoesNotHoldUpTeeAndItsLateResultIsDiscarded() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        CountDownLatch discarded = new CountDownLatch(1);
        try {
            assertEquals("tee", DeviceKeyStore.withStrongBoxFallback(() -> {
                release.await();
                return "late StrongBox key";
            }, discarded::countDown, () -> DeviceKeyStore.bounded(() -> "tee", 1000), 500));
        } finally {
            release.countDown();
        }
        assertTrue(discarded.await(2, TimeUnit.SECONDS));
    }

    @Test public void providerErrorFallsBackAndSuccessfulStrongBoxKeepsItsKey() throws Exception {
        assertEquals("tee", DeviceKeyStore.withStrongBoxFallback(() -> {
            throw new java.security.ProviderException("simulated Cipher.init failure");
        }, () -> {}, () -> "tee", 1000));
        assertEquals("strongbox", DeviceKeyStore.withStrongBoxFallback(() -> "strongbox",
            () -> fail("successful key must be retained"), () -> failFallback(), 1000));
    }

    private static String failFallback() {
        throw new AssertionError("successful StrongBox encryption must skip TEE");
    }

    @Test public void providerThatIgnoresInterruptCannotBlockTheVaultCaller() throws Exception {
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        try {
            IOException timeout = assertThrows(IOException.class, () -> DeviceKeyStore.bounded(() -> {
                entered.countDown();
                boolean completed = false;
                while (!completed) {
                    try { completed = release.await(2, TimeUnit.SECONDS); }
                    catch (InterruptedException ignored) { /* Simulate a provider retry that swallows interruption. */ }
                }
                return null;
            }, 2000));
            assertEquals(0, entered.getCount());
            assertEquals("DEVICE_KEYSTORE_TIMEOUT", timeout.getMessage());
        } finally {
            release.countDown();
        }
        assertEquals("ready", DeviceKeyStore.bounded(() -> "ready", 2000));
    }
}
