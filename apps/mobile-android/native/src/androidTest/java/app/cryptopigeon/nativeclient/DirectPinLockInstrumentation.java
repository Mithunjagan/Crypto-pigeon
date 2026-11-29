package app.cryptopigeon.nativeclient;

import android.content.Context;
import java.io.File;
import java.util.Locale;
import org.json.JSONObject;

/** Verifies the screen lock and vault lock against the actual native bridge. */
final class DirectPinLockInstrumentation {
    void run(Context context) throws Exception {
        File root = new File(context.getNoBackupFilesDir(), "direct-pin-test-" + Crypto.hex(Crypto.random(8)));
        try (NativeBridgeInstrumentation.Client client =
                     new NativeBridgeInstrumentation.Client(context, root, "http://127.0.0.1:9")) {
            client.create("direct-pin-test");
            client.json("/api/vault/shard7/saved", new JSONObject());
            client.json("/api/transport/config", new JSONObject().put("mode", "DIRECT_TOR_P2P"));
            java.lang.reflect.Field transport = NativeEngine.class.getDeclaredField("tor");
            transport.setAccessible(true);
            Object connected = transport.get(client.engine);
            String pin = String.format(Locale.ROOT, "%04d", new java.security.SecureRandom().nextInt(10000));
            client.json("/api/session/pin", new JSONObject().put("pin", pin));
            client.json("/api/session/lock", new JSONObject());

            check("quick_locked".equals(client.engine.state()), "QUICK_LOCK_STATE_MISSING");
            check(client.engine.deliveryEnabled(), "QUICK_LOCK_STOPPED_DIRECT_DELIVERY");
            check(connected != null && transport.get(client.engine) == connected, "QUICK_LOCK_REPLACED_TOR");
            client.raw("GET", "/api/contacts", null, true, null);
            check(client.status == 423, "QUICK_LOCK_EXPOSED_CONTACTS");
            client.raw("POST", "/api/fetch-messages", new JSONObject(), true, null);
            check(client.status == 423, "QUICK_LOCK_EXPOSED_MESSAGES");
            client.raw("GET", "/api/vault/files/shard7", null, true, null);
            check(client.status != 200, "QUICK_LOCK_EXPOSED_EXTERNAL_SHARD");

            client.json("/api/session/unlock", new JSONObject().put("pin", pin));
            client.json("/api/session/lock", new JSONObject());
            client.json("/api/vault/lock", new JSONObject());
            check("locked".equals(client.engine.state()), "FULL_LOCK_STATE_MISSING");
            check(!client.engine.deliveryEnabled(), "FULL_LOCK_KEPT_DELIVERY_ACTIVE");
            check(transport.get(client.engine) == null, "FULL_LOCK_KEPT_TOR_ACTIVE");
        } finally {
            if (root.exists()) NativeIo.deleteTree(root, context.getNoBackupFilesDir());
        }
    }

    private static void check(boolean condition, String code) {
        if (!condition) throw new AssertionError(code);
    }
}
