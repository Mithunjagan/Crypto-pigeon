package app.cryptopigeon.nativeclient;

import org.junit.Test;
import static org.junit.Assert.*;

public final class ProductionHardeningTest {
    @Test public void backoffIsIndependentAndCapped(){
        PeerRetry offline=new PeerRetry(),online=new PeerRetry();
        long now=10_000;
        for(long delay:new long[]{5_000,15_000,45_000,120_000,300_000,300_000}){
            assertTrue(offline.start(now));
            assertFalse(offline.start(now));
            offline.failed(now,0.5);
            assertFalse(offline.start(now+delay-1));
            now+=delay;
        }
        assertTrue(online.start(10_000));
        offline.wake();
        assertTrue(offline.start(10_000));
        offline.failed(10_000,1);
        assertFalse(offline.start(15_999));
        assertTrue(offline.start(16_000));
    }

    @Test public void inboundProofWakesOnlyThatPeerAndSurvivesAnInflightFailure(){
        PeerRetry replyingPeer=new PeerRetry(),otherPeer=new PeerRetry();
        assertTrue(replyingPeer.start(1_000));
        assertTrue(otherPeer.start(1_000));
        assertFalse(otherPeer.failed(1_000,0.5));

        replyingPeer.wake();
        assertFalse(replyingPeer.start(1_001));
        assertTrue(replyingPeer.failed(1_001,0.5));
        assertTrue(replyingPeer.start(1_001));
        assertFalse(otherPeer.start(1_001));

        assertFalse(replyingPeer.failed(1_001,0.5));
        assertFalse(replyingPeer.start(1_002));
        replyingPeer.wake();
        assertTrue(replyingPeer.start(1_002));
        assertFalse(otherPeer.start(1_002));
    }

    @Test public void prekeyRetentionStartsAtRetirement(){
        long created=100_000,retired=created+PrekeyRotation.INTERVAL_MS;
        assertFalse(PrekeyRotation.due(retired-1,created));
        assertTrue(PrekeyRotation.due(retired,created));
        assertTrue(retired>PrekeyRotation.expiryCutoff(retired+PrekeyRotation.GRACE_MS-1));
        assertEquals(retired,PrekeyRotation.expiryCutoff(retired+PrekeyRotation.GRACE_MS));
    }

    @Test public void paddingRoundTripsAndRejectsInvalidFrames(){
        byte[] plain=Crypto.utf8("{\"text\":\"a\"}");
        assertSame(plain,EnvelopePadding.decode(plain));
        byte[] padded=EnvelopePadding.encode(plain);
        assertEquals(256,padded.length);
        assertArrayEquals(plain,EnvelopePadding.decode(padded));
        assertEquals(512,EnvelopePadding.encode(new byte[252]).length);
        padded[255]=1;
        assertThrows(IllegalArgumentException.class,()->EnvelopePadding.decode(padded));
    }

    @Test public void spoolGcRequiresRecipientSignatureAndFinalDigest() throws Exception {
        byte[] seed=Crypto.random(32),other=Crypto.random(32);
        try{
            String digest="01".repeat(32),blob="00000000-0000-0000-0000-000000000001";
            String key=Crypto.b64(Crypto.edPublicSpki(seed));
            String signature=Crypto.b64(Crypto.edSign(seed,SenderSpool.acknowledgment(blob,digest)));
            assertTrue(SenderSpool.accepts(blob,digest,digest,key,signature));
            assertFalse(SenderSpool.accepts(blob,null,digest,key,signature));
            assertFalse(SenderSpool.accepts(blob,"02".repeat(32),digest,key,signature));
            assertFalse(SenderSpool.accepts(blob+"1",digest,digest,key,signature));
            assertFalse(SenderSpool.accepts(blob,digest,digest,Crypto.b64(Crypto.edPublicSpki(other)),signature));
        }finally{Crypto.wipe(seed,other);}
    }

    @Test public void vaultRequestRedactsEscapedPasswordsBeforeParsing() throws Exception {
        byte[] json=Crypto.utf8("{\"vaultId\":\"fixture\",\"pass\\u0077ord\":\"ab\\u0022c🕊\",\"other\":{\"password\":\"ordinary\"}}");
        try(VaultRequest request=VaultRequest.parse(json)){
            assertFalse(request.toString().contains("🕊"));
            assertEquals("fixture",request.getString("vaultId"));
            assertArrayEquals("ab\"c🕊".toCharArray(),VaultRequest.take(request,"password"));
            assertEquals("ordinary",request.getJSONObject("other").getString("password"));
        }finally{Crypto.wipe(json);}
        assertThrows(org.json.JSONException.class,()->VaultRequest.parse(Crypto.utf8("{password:\"plaintext\"}")));
    }
}
