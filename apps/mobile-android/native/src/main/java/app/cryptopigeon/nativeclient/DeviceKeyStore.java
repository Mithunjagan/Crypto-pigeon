package app.cryptopigeon.nativeclient;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import android.os.Build;
import java.security.KeyStore;
import java.io.IOException;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicReference;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;

/** Device-bound wrapping key. It never exposes an encoded key to application code. */
public final class DeviceKeyStore {
    private static final long OPERATION_TIMEOUT_MS = 12_000;
    private static final ThreadPoolExecutor operations = executor("cp-device-keystore");
    private static final ThreadPoolExecutor strongBoxOperations = executor("cp-strongbox");

    private static ThreadPoolExecutor executor(String name) {
        return new ThreadPoolExecutor(
        1, 1, 0, TimeUnit.MILLISECONDS, new ArrayBlockingQueue<>(1), work -> {
            Thread thread = new Thread(work, name);
            thread.setDaemon(true);
            return thread;
        });
    }

    private final String alias;
    private final String strongBoxAlias;
    public DeviceKeyStore(String alias){
        if(!alias.matches("cp-(?:vault|fixture)-fragment-v1-[a-f0-9]{32}"))throw new IllegalArgumentException("invalid_keystore_alias");
        this.alias=alias;
        this.strongBoxAlias=alias+"-strongbox";
    }
    static <T> T bounded(Callable<T> operation, long timeoutMs) throws Exception {
        final Future<T> future;
        try {
            future = operations.submit(operation);
        } catch (RejectedExecutionException busy) {
            throw new IOException("DEVICE_KEYSTORE_BUSY");
        }
        try {
            return future.get(timeoutMs, TimeUnit.MILLISECONDS);
        } catch (TimeoutException stalled) {
            future.cancel(true);
            operations.purge();
            throw new IOException("DEVICE_KEYSTORE_TIMEOUT");
        } catch (InterruptedException stopped) {
            future.cancel(true);
            operations.purge();
            Thread.currentThread().interrupt();
            throw new IOException("DEVICE_KEYSTORE_INTERRUPTED");
        } catch (ExecutionException failed) {
            if (failed.getCause() instanceof Exception) throw (Exception)failed.getCause();
            throw new IOException("DEVICE_KEYSTORE_FAILED");
        }
    }

    private static KeyStore store() throws Exception {
        KeyStore store=KeyStore.getInstance("AndroidKeyStore");store.load(null);
        return store;
    }

    private SecretKey existingKey() throws Exception {
        KeyStore store=store();
        SecretKey existing=(SecretKey)store.getKey(alias,null);
        return existing!=null?existing:(SecretKey)store.getKey(strongBoxAlias,null);
    }

    private SecretKey key() throws Exception {
        SecretKey existing=existingKey();
        if(existing==null)throw new IllegalStateException("device_fragment_key_missing");
        return existing;
    }

    private static SecretKey generate(String name,boolean strongBox) throws Exception {
        KeyGenerator generator=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
        KeyGenParameterSpec.Builder spec=new KeyGenParameterSpec.Builder(name,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true).setInvalidatedByBiometricEnrollment(false);
        if(strongBox)spec.setIsStrongBoxBacked(true);
        generator.init(spec.build());
        return generator.generateKey();
    }

    static <T> T withStrongBoxFallback(Callable<T> strongBox, Runnable discard, Callable<T> tee, long timeoutMs) throws Exception {
        CompletableFuture<T> result=new CompletableFuture<>();
        try {
            strongBoxOperations.execute(()->{
                if(result.isDone())return;
                boolean retained=false;
                try {retained=result.complete(strongBox.call());}
                catch(Exception failure){result.completeExceptionally(failure);}
                finally {if(!retained)discard.run();}
            });
        } catch(RejectedExecutionException busy) {
            return tee.call();
        }
        try {
            return result.get(timeoutMs,TimeUnit.MILLISECONDS);
        } catch(TimeoutException stalled) {
            if(!result.completeExceptionally(stalled)){
                try{return result.get();}
                catch(ExecutionException failed){/* The provider failed as the deadline expired. */}
            }
        } catch(InterruptedException stopped) {
            result.completeExceptionally(stopped);
            Thread.currentThread().interrupt();
            throw new IOException("DEVICE_KEYSTORE_INTERRUPTED");
        } catch(ExecutionException failed) {
            // StrongBox generation or encryption failed. The separate provider worker can still use TEE.
        }
        return tee.call();
    }

    private static Crypto.Sealed encrypt(Callable<SecretKey> key, AtomicReference<byte[]> input, String context) throws Exception {
        Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE,key.call());
        cipher.updateAAD(Crypto.utf8(context));
        byte[] owned=input.getAndSet(null);
        if(owned==null)throw new IOException("DEVICE_KEYSTORE_INTERRUPTED");
        try{return new Crypto.Sealed(cipher.getIV(),cipher.doFinal(owned));}
        finally{Crypto.wipe(owned);}
    }

    public Crypto.Sealed wrap(byte[] share,String context) throws Exception {
        AtomicReference<byte[]> input = new AtomicReference<>(share.clone());
        try {
            SecretKey existing=bounded(this::existingKey,OPERATION_TIMEOUT_MS);
            if(existing!=null)return bounded(()->encrypt(()->existing,input,context),OPERATION_TIMEOUT_MS);
            Callable<Crypto.Sealed> tee=()->bounded(()->encrypt(()->generate(alias,false),input,context),OPERATION_TIMEOUT_MS);
            if(Build.VERSION.SDK_INT<28)return tee.call();
            AtomicReference<byte[]> candidate=new AtomicReference<>(share.clone());
            try {
                return withStrongBoxFallback(()->encrypt(()->generate(strongBoxAlias,true),candidate,context),()->{
                    try{store().deleteEntry(strongBoxAlias);}
                    catch(Exception unavailable){/* The valid TEE alias takes precedence over an orphan. */}
                },tee,OPERATION_TIMEOUT_MS);
            } finally {Crypto.wipe(candidate.getAndSet(null));}
        } finally {
            Crypto.wipe(input.getAndSet(null));
        }
    }
    public byte[] unwrap(Crypto.Sealed value,String context) throws Exception {
        if(value.nonce.length!=12||value.ciphertext.length<16)throw new IllegalArgumentException("invalid_fragment_ciphertext");
        AtomicReference<byte[]> result = new AtomicReference<>();
        boolean[] abandoned = {false};
        try {
            bounded(() -> {
                Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.DECRYPT_MODE,key(),new GCMParameterSpec(128,value.nonce));cipher.updateAAD(Crypto.utf8(context));
                if (Thread.currentThread().isInterrupted()) throw new IOException("DEVICE_KEYSTORE_INTERRUPTED");
                byte[] clear = cipher.doFinal(value.ciphertext);
                synchronized (result) {
                    if (abandoned[0] || Thread.currentThread().isInterrupted()) Crypto.wipe(clear);
                    else result.set(clear);
                }
                return null;
            }, OPERATION_TIMEOUT_MS);
            return result.getAndSet(null);
        } finally {
            synchronized (result) {
                abandoned[0] = true;
                Crypto.wipe(result.getAndSet(null));
            }
        }
    }
    public boolean hardwareBacked() throws Exception {
        return bounded(() -> {
            SecretKeyFactory factory=SecretKeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
            KeyInfo info=(KeyInfo)factory.getKeySpec(key(),KeyInfo.class);return info.isInsideSecureHardware();
        }, OPERATION_TIMEOUT_MS);
    }
    public void delete() throws Exception {
        bounded(() -> {KeyStore store=store();store.deleteEntry(alias);store.deleteEntry(strongBoxAlias);return null;}, OPERATION_TIMEOUT_MS);
    }
}
