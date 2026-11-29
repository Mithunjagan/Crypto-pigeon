package app.cryptopigeon.nativeclient;

final class PeerRetry {
    private static final long[] DELAYS_MS={5_000,15_000,45_000,120_000,300_000};
    private int failures;
    private long nextAttempt;
    private boolean inFlight;
    private boolean awakenedInFlight;

    boolean start(long now){
        if(inFlight||now<nextAttempt)return false;
        inFlight=true;
        return true;
    }

    boolean failed(long now,double jitter){
        inFlight=false;
        if(awakenedInFlight){
            awakenedInFlight=false;
            return true;
        }
        long base=DELAYS_MS[failures];
        failures=Math.min(failures+1,DELAYS_MS.length-1);
        nextAttempt=now+Math.min(300_000,Math.round(base*(0.8+0.4*jitter)));
        return false;
    }

    void wake(){
        failures=0;
        nextAttempt=0;
        awakenedInFlight=inFlight;
    }
}
