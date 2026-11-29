package app.cryptopigeon.nativeclient;

import java.util.function.LongSupplier;
import java.util.regex.Pattern;

/** Cheap, vault-independent checks for the two supported inbound HTTP routes. */
final class OnionRequestGate {
    static final long CLOCK_WINDOW_MS = 600_000;
    static final long NONCE_RETENTION_MS = 2 * CLOCK_WINDOW_MS;
    static final Pattern CHUNK_PATH = Pattern.compile("/p2p/v1/attachments/([a-f0-9-]{36})/chunks/([0-9]{1,3})");
    private static final Pattern NONCE = Pattern.compile("[a-f0-9]{32}");
    private static final Pattern SIGNATURE = Pattern.compile("[A-Za-z0-9+/]{86}==");

    static int bodyLimit(String method, String path) {
        if ("POST".equals(method) && "/p2p/v1/envelopes".equals(path)) return 768 * 1024;
        if ("GET".equals(method) && CHUNK_PATH.matcher(path).matches()) return 0;
        return -1;
    }

    static boolean validHeaders(String nonce, String signature) {
        return nonce != null && signature != null && NONCE.matcher(nonce).matches() && SIGNATURE.matcher(signature).matches();
    }

    static byte[] signingBytes(String sender,long time,String nonce,String method,String path,String body) throws Exception {
        return Crypto.utf8(new org.json.JSONArray().put("cp-onion-request-v1").put(sender).put(time).put(nonce)
            .put(method).put(path).put(Crypto.b64(Crypto.utf8(body))).toString().replace("\\/", "/"));
    }

    static boolean authenticated(byte[] key, String signature, String sender, long time, String nonce,
                                 String method, String path, String body) throws Exception {
        return key!=null&&validHeaders(nonce,signature)&&Crypto.edVerifySpki(key,
            signingBytes(sender,time,nonce,method,path,body),Crypto.unb64(signature));
    }

    static boolean inWindow(long now, long timestamp) {
        return timestamp >= now - CLOCK_WINDOW_MS && timestamp <= now + CLOCK_WINDOW_MS;
    }

    static final class Bucket {
        private final LongSupplier clock;
        private final int burst;
        private final int perSecond;
        private long last;
        private double tokens;

        Bucket(LongSupplier clock, int burst, int perSecond) {
            this.clock = clock;
            this.burst = burst;
            this.perSecond = perSecond;
            last = clock.getAsLong();
            tokens = burst;
        }

        synchronized boolean take() {
            long now = clock.getAsLong();
            tokens = Math.min(burst, tokens + Math.max(0, now - last) * (perSecond / 1000.0));
            last = now;
            if (tokens < 1) return false;
            tokens--;
            return true;
        }
    }
}
