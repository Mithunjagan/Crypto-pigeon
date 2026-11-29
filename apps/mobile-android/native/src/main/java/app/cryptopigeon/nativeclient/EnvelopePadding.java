package app.cryptopigeon.nativeclient;

import java.nio.ByteBuffer;
import java.util.Arrays;

final class EnvelopePadding {
    static final int VERSION=1;
    private static final int HEADER=5;
    private static final int BUCKET=256;

    static byte[] encode(byte[] payload){
        byte[] framed=new byte[bucket(payload.length)];
        ByteBuffer.wrap(framed).put((byte)VERSION).putInt(payload.length).put(payload);
        return framed;
    }

    static byte[] decode(byte[] payload){
        if(payload.length==0||payload[0]=='{')return payload;
        if(payload.length<HEADER||payload[0]!=VERSION)throw new IllegalArgumentException("INVALID_PAYLOAD_VERSION");
        int length=ByteBuffer.wrap(payload,1,4).getInt();
        if(length<2||length>payload.length-HEADER||bucket(length)!=payload.length)
            throw new IllegalArgumentException("INVALID_PAYLOAD_PADDING");
        for(int i=HEADER+length;i<payload.length;i++)
            if(payload[i]!=0)throw new IllegalArgumentException("INVALID_PAYLOAD_PADDING");
        return Arrays.copyOfRange(payload,HEADER,HEADER+length);
    }

    private static int bucket(int length){return ((length+HEADER+BUCKET-1)/BUCKET)*BUCKET;}
}
