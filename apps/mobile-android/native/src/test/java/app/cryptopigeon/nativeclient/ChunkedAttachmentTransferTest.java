package app.cryptopigeon.nativeclient;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import org.json.*;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import static org.junit.Assert.*;

public final class ChunkedAttachmentTransferTest {
    @Rule public TemporaryFolder temp = new TemporaryFolder();
    private static JSONObject buildManifestAndChunks(byte[] plaintext, Map<Integer, JSONObject> outChunks) throws Exception {
        String attachmentId = Crypto.hex(Crypto.random(16));
        String blobId = UUID.randomUUID().toString();
        byte[] key = Crypto.random(32);
        int chunkSize = 65536;
        int chunkCount = Math.max(1, (plaintext.length + chunkSize - 1) / chunkSize);
        JSONArray nonces = new JSONArray();
        for (int i = 0; i < chunkCount; i++) {
            byte[] part = Arrays.copyOfRange(plaintext, i * chunkSize, Math.min((i + 1) * chunkSize, plaintext.length));
            byte[] nonce = Crypto.random(12);
            byte[] encrypted = ChunkedAttachmentTransfer.cipherChunk(
                part, key, nonce, ChunkedAttachmentTransfer.chunkAad(attachmentId, i, chunkCount), true
            );
            String nonceB64 = Crypto.b64(nonce);
            nonces.put(nonceB64);
            outChunks.put(i, new JSONObject().put("nonce", nonceB64).put("ciphertext", Crypto.b64(encrypted)));
        }
        return new JSONObject()
            .put("attachmentId", attachmentId)
            .put("blobId", blobId)
            .put("originalFilename", "resume-test.bin")
            .put("claimedMimeType", "application/octet-stream")
            .put("totalPlaintextSize", plaintext.length)
            .put("chunkCount", chunkCount)
            .put("chunkSize", chunkSize)
            .put("chunkNonces", nonces)
            .put("fullFileDigest", Crypto.hex(Crypto.sha256(plaintext)))
            .put("attachmentKey", Crypto.b64(key))
            .put("encryptionVersion", 1);
    }

    @Test
    public void interruptedDownloadResumesWithoutRefetchingCachedChunksAndVerifiesSha256() throws Exception {
        byte[] plaintext = new byte[65536 * 5 + 12345];
        new Random(42L).nextBytes(plaintext);
        Map<Integer, JSONObject> remote = new HashMap<>();
        JSONObject manifest = buildManifestAndChunks(plaintext, remote);

        Map<Integer, JSONObject> localCache = new HashMap<>();
        List<Integer> firstAttemptIndices = new ArrayList<>();
        AtomicInteger failAt = new AtomicInteger(3);

        ChunkedAttachmentTransfer.ChunkPersister persister = (index, nonce, ciphertext) ->
            localCache.put(index, new JSONObject().put("nonce", nonce).put("ciphertext", ciphertext));

        try {
            ChunkedAttachmentTransfer.fetchMissingChunks(
                manifest,
                new HashSet<>(localCache.keySet()),
                index -> {
                    firstAttemptIndices.add(index);
                    if (index == failAt.get()) throw new IOException("TRANSIENT_TOR_RESET");
                    return remote.get(index);
                },
                persister
            );
            fail("Expected simulated interruption at chunk 3");
        } catch (IOException expected) {
            assertEquals("TRANSIENT_TOR_RESET", expected.getMessage());
        }

        assertEquals(Arrays.asList(0, 1, 2, 3), firstAttemptIndices);
        assertEquals(new HashSet<>(Arrays.asList(0, 1, 2)), localCache.keySet());

        List<Integer> resumeAttemptIndices = new ArrayList<>();
        int fetchedOnResume = ChunkedAttachmentTransfer.fetchMissingChunks(
            manifest,
            new HashSet<>(localCache.keySet()),
            index -> {
                resumeAttemptIndices.add(index);
                return remote.get(index);
            },
            persister
        );

        assertEquals(3, fetchedOnResume);
        assertEquals(Arrays.asList(3, 4, 5), resumeAttemptIndices);
        assertEquals(6, localCache.size());

        byte[] assembled = ChunkedAttachmentTransfer.assembleAndVerify(manifest, localCache::get);
        assertArrayEquals(plaintext, assembled);

        // Verify 400-chunk index math for 25 MiB boundary
        Set<Integer> partial25MiB = new HashSet<>();
        for (int i = 0; i < 312; i++) partial25MiB.add(i);
        List<Integer> remaining = ChunkedAttachmentTransfer.missingChunkIndices(400, partial25MiB);
        assertEquals(88, remaining.size());
        assertEquals(Integer.valueOf(312), remaining.get(0));
        assertEquals(Integer.valueOf(399), remaining.get(remaining.size() - 1));
    }

    @Test
    public void streamsTwentyFiveMiBFromDiskAfterInterruption() throws Exception {
        int chunkSize=65536,count=400,cutoff=237;
        String id=Crypto.hex(Crypto.random(16));
        byte[] key=Crypto.random(32),plaintext=new byte[chunkSize];
        JSONArray nonces=new JSONArray();
        MessageDigest expected=MessageDigest.getInstance("SHA-256");
        for(int index=0;index<count;index++){
            Arrays.fill(plaintext,(byte)index);
            expected.update(plaintext);
            nonces.put(Crypto.b64(Crypto.random(12)));
        }
        byte[] hash=expected.digest();
        JSONObject manifest=new JSONObject().put("attachmentId",id).put("attachmentKey",Crypto.b64(key))
            .put("chunkCount",count).put("chunkSize",chunkSize).put("totalPlaintextSize",chunkSize*count)
            .put("chunkNonces",nonces).put("fullFileDigest",Crypto.hex(hash));
        Path spool=temp.newFolder().toPath();
        Set<Integer> cached=new HashSet<>();
        ChunkedAttachmentTransfer.ChunkFetcher remote=index->{
            Arrays.fill(plaintext,(byte)index);
            String nonce=nonces.getString(index);
            byte[] encrypted=ChunkedAttachmentTransfer.cipherChunk(plaintext,key,Crypto.unb64(nonce),
                ChunkedAttachmentTransfer.chunkAad(id,index,count),true);
            return new JSONObject().put("nonce",nonce).put("ciphertext",Crypto.b64(encrypted));
        };
        ChunkedAttachmentTransfer.ChunkPersister persist=(index,nonce,ciphertext)->Files.write(spool.resolve(index+".bin"),Crypto.unb64(ciphertext));
        assertThrows(IOException.class,()->ChunkedAttachmentTransfer.fetchMissingChunks(manifest,cached,index->{
            if(index==cutoff)throw new IOException("SIMULATED_INTERRUPTION");
            return remote.fetch(index);
        },persist));
        assertEquals(cutoff,cached.size());
        assertEquals(count-cutoff,ChunkedAttachmentTransfer.fetchMissingChunks(manifest,cached,index->{
            assertTrue(index>=cutoff);
            return remote.fetch(index);
        },persist));
        MessageDigest written=MessageDigest.getInstance("SHA-256");
        try(OutputStream sink=new java.security.DigestOutputStream(OutputStream.nullOutputStream(),written)){
            ChunkedAttachmentTransfer.writeVerified(manifest,index->new JSONObject()
                .put("nonce",nonces.getString(index)).put("ciphertext",Crypto.b64(Files.readAllBytes(spool.resolve(index+".bin")))),sink);
        }
        assertArrayEquals(hash,written.digest());
    }

    @Test
    public void rejectsTamperedCiphertextSwappedChunkNonceMismatchAndDigestMismatch() throws Exception {
        byte[] plaintext = new byte[65536 * 2 + 100];
        new Random(99L).nextBytes(plaintext);
        Map<Integer, JSONObject> remote = new HashMap<>();
        JSONObject manifest = buildManifestAndChunks(plaintext, remote);

        // 1. Nonce mismatch
        Map<Integer, JSONObject> badNonce = new HashMap<>(remote);
        badNonce.put(1, new JSONObject(remote.get(1).toString()).put("nonce", Crypto.b64(Crypto.random(12))));
        assertThrows(SecurityException.class, () -> ChunkedAttachmentTransfer.assembleAndVerify(manifest, badNonce::get));

        // 2. Ciphertext bit flip (AES-GCM tag rejection)
        Map<Integer, JSONObject> badCipher = new HashMap<>(remote);
        byte[] bytes = Crypto.unb64(remote.get(0).getString("ciphertext"));
        bytes[0] ^= 1;
        badCipher.put(0, new JSONObject(remote.get(0).toString()).put("ciphertext", Crypto.b64(bytes)));
        assertThrows(Exception.class, () -> ChunkedAttachmentTransfer.assembleAndVerify(manifest, badCipher::get));

        // 3. Swapped chunk (AAD binds chunkIndex)
        Map<Integer, JSONObject> swapped = new HashMap<>(remote);
        swapped.put(0, remote.get(1));
        JSONObject swappedManifest = new JSONObject(manifest.toString());
        swappedManifest.getJSONArray("chunkNonces").put(0, remote.get(1).getString("nonce"));
        assertThrows(Exception.class, () -> ChunkedAttachmentTransfer.assembleAndVerify(swappedManifest, swapped::get));

        // 4. Full-file SHA-256 digest mismatch
        JSONObject badDigestManifest = new JSONObject(manifest.toString())
            .put("fullFileDigest", "0".repeat(64));
        assertThrows(SecurityException.class, () -> ChunkedAttachmentTransfer.assembleAndVerify(badDigestManifest, remote::get));
    }
}
