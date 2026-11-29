package app.cryptopigeon.nativeclient;

final class PrekeyRotation {
    static final int FIRST_ROTATED_ID=1_000_000_000;
    static final long INTERVAL_MS=7L*24*60*60*1000;
    static final long GRACE_MS=2*INTERVAL_MS;

    static boolean due(long now,long rotatedAt){return now-rotatedAt>=INTERVAL_MS;}
    static long expiryCutoff(long now){return now-GRACE_MS;}
}
