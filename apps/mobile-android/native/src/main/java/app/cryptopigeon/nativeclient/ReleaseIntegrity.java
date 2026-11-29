package app.cryptopigeon.nativeclient;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import java.security.MessageDigest;

/** Gate the production entry point before the JNI-backed vault engine is loaded. */
final class ReleaseIntegrity {
    static void verify(Context context) throws Exception {
        if("debug".equals(BuildConfig.BUILD_TYPE))return;
        String expected=BuildConfig.RELEASE_CERT_SHA256;
        if(!"app.cryptopigeon.nativeclient".equals(context.getPackageName())||!expected.matches("[a-f0-9]{64}"))
            throw new SecurityException("RELEASE_IDENTITY_INVALID");
        PackageManager manager=context.getPackageManager();
        Signature[] signers;
        if(Build.VERSION.SDK_INT>=28){
            PackageInfo info=manager.getPackageInfo(context.getPackageName(),PackageManager.GET_SIGNING_CERTIFICATES);
            signers=info.signingInfo==null?null:info.signingInfo.getApkContentsSigners();
        }else{
            signers=manager.getPackageInfo(context.getPackageName(),PackageManager.GET_SIGNATURES).signatures;
        }
        if(signers==null||signers.length!=1||!MessageDigest.isEqual(Crypto.unhex(expected),
            MessageDigest.getInstance("SHA-256").digest(signers[0].toByteArray())))
            throw new SecurityException("RELEASE_SIGNER_MISMATCH");
    }
}
