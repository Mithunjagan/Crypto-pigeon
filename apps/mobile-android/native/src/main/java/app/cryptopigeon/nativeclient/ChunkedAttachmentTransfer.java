package app.cryptopigeon.nativeclient;

import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Pure-Java chunked attachment resume and AEAD/SHA-256 verification helpers.
 * Shared between NativeEngine and JVM regression tests.
 */
final class ChunkedAttachmentTransfer {
    @FunctionalInterface
    interface ChunkFetcher {
        JSONObject fetch(int chunkIndex) throws Exception;
    }

    @FunctionalInterface
    interface ChunkPersister {
        void persist(int chunkIndex, String nonce, String ciphertext) throws Exception;
    }

    private ChunkedAttachmentTransfer() {}

    static byte[] chunkAad(String attachmentIdHex, int index, int count) {
        return ByteBuffer.allocate(28)
            .put(Crypto.unhex(attachmentIdHex))
            .putInt(index)
            .putInt(count)
            .putInt(1)
            .array();
    }

    static byte[] cipherChunk(byte[] data, byte[] key, byte[] nonce, byte[] aad, boolean encrypt) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(encrypt ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(aad);
        return cipher.doFinal(data);
    }

    /** Returns the ordered chunk indices not yet persisted locally. */
    static List<Integer> missingChunkIndices(int chunkCount, Set<Integer> cachedIndices) {
        List<Integer> missing = new ArrayList<>();
        for (int index = 0; index < chunkCount; index++) {
            if (!cachedIndices.contains(index)) {
                missing.add(index);
            }
        }
        return missing;
    }

    /** Downloads only missing chunks, validating manifest nonces and bounded chunk size before persisting. */
    static int fetchMissingChunks(JSONObject manifest, Set<Integer> cachedIndices, ChunkFetcher fetcher, ChunkPersister persister) throws Exception {
        int chunkCount = manifest.getInt("chunkCount");
        int fetched = 0;
        for (int index : missingChunkIndices(chunkCount, cachedIndices)) {
            fetchChunk(manifest,index,fetcher,persister);
            cachedIndices.add(index);
            fetched++;
        }
        return fetched;
    }

    static void fetchChunk(JSONObject manifest, int index, ChunkFetcher fetcher, ChunkPersister persister) throws Exception {
        JSONObject part=fetcher.fetch(index);
        byte[] key=Crypto.unb64(manifest.getString("attachmentKey")),verified=null;
        try {
            verified=decryptChunk(manifest,index,part,key);
            persister.persist(index,part.getString("nonce"),part.getString("ciphertext"));
        } finally { Crypto.wipe(key,verified); }
    }

    private static byte[] decryptChunk(JSONObject manifest,int index,JSONObject part,byte[] key) throws Exception {
        int chunkSize=manifest.getInt("chunkSize");
        int expectedSize=Math.min(chunkSize,manifest.getInt("totalPlaintextSize")-index*chunkSize);
        String expectedNonce=manifest.getJSONArray("chunkNonces").getString(index);
        if (!expectedNonce.equals(part.getString("nonce"))) throw new SecurityException("attachment_nonce_mismatch");
        byte[] ciphertext=Crypto.unb64(part.getString("ciphertext"));
        if (expectedSize<0||ciphertext.length!=expectedSize+16) throw new SecurityException("attachment_size_mismatch");
        return cipherChunk(ciphertext,key,Crypto.unb64(expectedNonce),
            chunkAad(manifest.getString("attachmentId"),index,manifest.getInt("chunkCount")),false);
    }

    /** Decrypts all chunks with AES-256-GCM AAD, checks exact size, and verifies full-file SHA-256. */
    static byte[] assembleAndVerify(JSONObject manifest, ChunkFetcher chunkReader) throws Exception {
        try (ByteArrayOutputStream output = new ByteArrayOutputStream(Math.max(0, manifest.getInt("totalPlaintextSize")))) {
            writeVerified(manifest,chunkReader,output);
            return output.toByteArray();
        }
    }

    /** The caller publishes the output only after the full digest matches. */
    static void writeVerified(JSONObject manifest,ChunkFetcher chunkReader,OutputStream output) throws Exception {
        byte[] key=Crypto.unb64(manifest.getString("attachmentKey"));
        try{
            MessageDigest digest=MessageDigest.getInstance("SHA-256");
            int count=manifest.getInt("chunkCount"),written=0;
            for(int index=0;index<count;index++){
                byte[] plain=decryptChunk(manifest,index,chunkReader.fetch(index),key);
                try{digest.update(plain);output.write(plain);written+=plain.length;}
                finally{Crypto.wipe(plain);}
            }
            if(written!=manifest.getInt("totalPlaintextSize")||!MessageDigest.isEqual(digest.digest(),Crypto.unhex(manifest.getString("fullFileDigest"))))
                throw new SecurityException("attachment_integrity_failed");
        }finally{Crypto.wipe(key);}
    }
}
