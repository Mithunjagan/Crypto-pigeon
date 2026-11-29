package app.cryptopigeon.nativeclient;

/** Default-network state only; callback capability data avoids synchronous Android queries. */
final class NetworkHandover {
    private static final long NEWNYM_COOLDOWN_MS=10_000;
    private String current;
    private boolean validated;
    static long recoveryDelayMillis(boolean controlReady,long elapsedSinceWakeMs){
        return Math.max(controlReady?0:1000,NEWNYM_COOLDOWN_MS-elapsedSinceWakeMs);
    }
    synchronized boolean available(String network){
        if(network.equals(current))return false;
        current=network;validated=false;return true;
    }
    synchronized boolean validationChanged(String network,boolean valid){
        if(!network.equals(current))return false;
        boolean changed=valid!=validated;
        validated=valid;return changed;
    }
    synchronized boolean lost(String network){
        if(!network.equals(current))return false;
        current=null;validated=false;return true;
    }
}
