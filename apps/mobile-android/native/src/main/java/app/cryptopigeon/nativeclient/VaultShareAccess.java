package app.cryptopigeon.nativeclient;

import java.io.IOException;

/** Factor checks shared by the Android vault and JVM tests. */
final class VaultShareAccess {
    @FunctionalInterface
    interface SealedShare {
        byte[] unwrap() throws Exception;
    }

    static byte[] browserShare(String browser, SealedShare mirror) throws Exception {
        if (browser == null || browser.isEmpty()) return mirror.unwrap();
        if (browser.length() != 64) throw new IOException("fragment_invalid");
        return Crypto.unb64(browser);
    }

    static void requireSegment(boolean external, byte[] capsule) throws IOException {
        if (external && (capsule == null || capsule.length == 0)) throw new IOException("SHARD7_FILE_REQUIRED");
    }
}
