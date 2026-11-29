package app.cryptopigeon.nativeclient;

final class SenderSpool {
    static final long MAX_AGE_MS=7L*24*60*60*1000;
    static final long MAX_BYTES=256L*1024*1024;

    static long reservedBytes(int size,int chunks){
        // Base64 ciphertext, authentication tags, nonces and per-row overhead.
        return (size+2L)/3*4+128L*chunks;
    }

    static byte[] acknowledgment(String blob,String digest){
        return Crypto.utf8("cp-attachment-complete-v1\\0"+blob+"\\0"+digest);
    }

    static boolean accepts(String blob,String expected,String received,String publicKey,String signature) throws Exception {
        if(expected==null||!expected.equals(received)||publicKey==null)return false;
        return Crypto.edVerifySpki(Crypto.unb64(publicKey),acknowledgment(blob,received),Crypto.unb64(signature));
    }
}
