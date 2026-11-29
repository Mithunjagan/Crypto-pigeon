package app.cryptopigeon.nativeclient;

import java.io.File;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.concurrent.atomic.AtomicLong;
import org.json.JSONObject;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import static org.junit.Assert.*;

public final class VaultAndOnionGuardTest {
    @Rule public TemporaryFolder temp = new TemporaryFolder();

    @Test public void limitsRoutesBodiesAndBurstsBeforeAuthentication() {
        String chunk="/p2p/v1/attachments/00000000-0000-0000-0000-000000000000/chunks/399";
        assertEquals(768*1024,OnionRequestGate.bodyLimit("POST","/p2p/v1/envelopes"));
        assertEquals(0,OnionRequestGate.bodyLimit("GET",chunk));
        assertEquals(-1,OnionRequestGate.bodyLimit("POST",chunk));
        assertEquals(-1,OnionRequestGate.bodyLimit("GET","/api/vault/status"));
        assertFalse(OnionRequestGate.validHeaders("invalid","invalid"));
        AtomicLong clock=new AtomicLong(10_000);
        OnionRequestGate.Bucket global=new OnionRequestGate.Bucket(clock::get,2,2);
        assertTrue(global.take());
        assertTrue(global.take());
        assertFalse(global.take());
        clock.addAndGet(500);
        assertTrue(global.take());
        assertFalse(global.take());
    }

    @Test public void verifiesPinnedSignaturesAndRejectsReplayAfterRestart() throws Exception {
        long now=1_000_000;
        String sender="peer",nonce="0123456789abcdef0123456789abcdef",path="/p2p/v1/envelopes";
        byte[] seed=Crypto.random(32);
        try{
            byte[] key=Crypto.edPublicSpki(seed);
            String signature=Crypto.b64(Crypto.edSign(seed,OnionRequestGate.signingBytes(sender,now,nonce,"POST",path,"{}")));
            assertTrue(OnionRequestGate.authenticated(key,signature,sender,now,nonce,"POST",path,"{}"));
            assertFalse(OnionRequestGate.authenticated(key,signature,sender,now,nonce,"POST",path,"{\"forged\":true}"));
            assertFalse(OnionRequestGate.authenticated(null,signature,sender,now,nonce,"POST",path,"{}"));
            File file=temp.newFile();
            OnionNonceJournal journal=new OnionNonceJournal(file,now);
            assertFalse(journal.claim(sender,nonce,now-OnionRequestGate.CLOCK_WINDOW_MS-1,now));
            assertEquals(0,file.length());
            assertTrue(journal.claim(sender,nonce,now+OnionRequestGate.CLOCK_WINDOW_MS,now));
            assertFalse(journal.claim(sender,nonce,now,now));
            OnionNonceJournal restarted=new OnionNonceJournal(file,now+1_000);
            assertFalse(restarted.claim(sender,nonce,now+1_000,now+1_000));
            assertFalse(restarted.claim(sender,nonce,now+OnionRequestGate.CLOCK_WINDOW_MS,now+OnionRequestGate.NONCE_RETENTION_MS));
            restarted.prune(now+OnionRequestGate.NONCE_RETENTION_MS+1);
            assertEquals(0,file.length());
            assertTrue(restarted.claim(sender,nonce,now+OnionRequestGate.NONCE_RETENTION_MS+1,now+OnionRequestGate.NONCE_RETENTION_MS+1));
        }finally{Crypto.wipe(seed);}
    }

    @Test public void sealedBrowserMirrorRestoresShareAndSeventhSegmentIsStillRequired() throws Exception {
        byte[] key=Crypto.random(32),wrapped=Crypto.random(48);
        byte[][] shares=SevenShares.split(wrapped),hashes=new byte[7][];
        try{
            for(int index=0;index<shares.length;index++)hashes[index]=Crypto.sha256(shares[index]);
            Crypto.Sealed hardwareSlot=Crypto.seal(shares[4],key,"device-slot");
            Crypto.wipe(shares[4]);
            shares[4]=VaultShareAccess.browserShare(null,()->Crypto.unseal(hardwareSlot.ciphertext,key,"device-slot",hardwareSlot.nonce));
            byte[] reconstructed=SevenShares.collect(shares,hashes);
            try{assertArrayEquals(wrapped,reconstructed);}finally{Crypto.wipe(reconstructed);}
            assertThrows(GeneralSecurityException.class,()->VaultShareAccess.browserShare(null,()->{throw new GeneralSecurityException("device_fragment_key_missing");}));
            IOException missing=assertThrows(IOException.class,()->VaultShareAccess.requireSegment(true,null));
            assertEquals("SHARD7_FILE_REQUIRED",missing.getMessage());
            assertThrows(IOException.class,()->VaultShareAccess.requireSegment(true,new byte[0]));
            VaultShareAccess.requireSegment(false,null); // Legacy relay vaults still require their relay share.
            Crypto.wipe(shares[6]);shares[6]=null;
            assertThrows(IllegalStateException.class,()->SevenShares.collect(shares,hashes));
        }finally{Crypto.wipe(key,wrapped);Crypto.wipe(shares);Crypto.wipe(hashes);}
    }

    @Test public void argon2idMetadataMatchesLegacyDefaultsAndRejectsInvalidCost() throws Exception {
        Crypto.VaultKdf legacy=Crypto.VaultKdf.read(new JSONObject());
        JSONObject stored=new JSONObject().put("vaultKdf",legacy.metadata());
        Crypto.VaultKdf persisted=Crypto.VaultKdf.read(new JSONObject(stored.toString()));
        assertEquals(65536,persisted.memory);assertEquals(3,persisted.iterations);
        assertEquals(1,persisted.parallelism);assertEquals(19,persisted.version);
        char[] passphrase="Passphrase123fortest".toCharArray();
        try(Crypto.VaultKeys legacyKeys=Crypto.deriveVaultKeys("test-vault-id",passphrase,legacy);
            Crypto.VaultKeys persistedKeys=Crypto.deriveVaultKeys("test-vault-id",passphrase,persisted)){
            assertArrayEquals(legacyKeys.kek,persistedKeys.kek);
            assertArrayEquals(legacyKeys.writer,persistedKeys.writer);
        }finally{java.util.Arrays.fill(passphrase,'\0');}
        stored.getJSONObject("vaultKdf").put("m",1);
        assertThrows(IllegalArgumentException.class,()->Crypto.VaultKdf.read(stored));
    }
}
