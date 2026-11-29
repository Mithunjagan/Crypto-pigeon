package app.cryptopigeon.nativeclient;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import java.io.File;
import java.io.IOException;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import net.zetetic.database.sqlcipher.SQLiteDatabase;

/** SQLCipher with the desktop raw-key format, stored in the app's no-backup area. */
public final class NativeDatabase implements AutoCloseable {
    static {System.loadLibrary("sqlcipher");}
    private static final int SCHEMA_VERSION=1;
    public final File file;
    private SQLiteDatabase database;

    public NativeDatabase(Context context,File file,byte[] sqlKey) throws Exception {
        if(sqlKey.length!=32)throw new IllegalArgumentException("invalid_database_key");
        this.file=file;
        File parent=file.getParentFile();
        if(!parent.isDirectory()&&!parent.mkdirs())throw new IOException("vault_directory_unavailable");
        File backup=new File(parent,file.getName()+".bak");
        boolean existing=file.isFile()&&file.length()>0;
        byte[] rawKey=Crypto.sqlCipherRawKey(sqlKey);
        boolean snapshotReady=false;
        try {
            // The SQLCipher default handler deletes the database and its sidecars on corruption.
            // Preserve the vault so the migration snapshot or external recovery remains available.
            database=SQLiteDatabase.openOrCreateDatabase(file,rawKey,null,(db,corruption)->{
                throw corruption;
            },null);
            database.setForeignKeyConstraintsEnabled(true);
            if(!database.enableWriteAheadLogging())throw new IOException("VAULT_WAL_UNAVAILABLE");
            database.rawExecSQL("PRAGMA synchronous=FULL");
            database.rawExecSQL("PRAGMA secure_delete=ON");
            if(!"ok".equals(text("PRAGMA quick_check")))throw new IOException("VAULT_DATABASE_CHECK_FAILED");
            int version=Integer.parseInt(text("PRAGMA user_version"));
            if(version<0||version>SCHEMA_VERSION)throw new IOException("VAULT_SCHEMA_UNSUPPORTED");
            if(version<SCHEMA_VERSION){
                integrityCheck();
                if(existing){
                    checkpoint();
                    NativeIo.atomic(backup,out->java.nio.file.Files.copy(file.toPath(),out));
                    snapshotReady=true;
                }
                database.beginTransaction();
                try {
                    migrateFromUnversioned(context);
                    database.execSQL("PRAGMA user_version="+SCHEMA_VERSION);
                    database.setTransactionSuccessful();
                }finally{database.endTransaction();}
                checkpoint();
                integrityCheck();
            }
            if(backup.isFile()){
                if(!snapshotReady)integrityCheck();
                java.nio.file.Files.delete(backup.toPath());
            }
        }catch(Exception error){
            boolean closed=false;
            try{close();closed=true;}
            catch(Exception closeFailure){error.addSuppressed(closeFailure);}
            if(snapshotReady&&closed)try{
                java.nio.file.Files.deleteIfExists(new File(file.getPath()+"-wal").toPath());
                java.nio.file.Files.deleteIfExists(new File(file.getPath()+"-shm").toPath());
                NativeIo.atomic(file,out->java.nio.file.Files.copy(backup.toPath(),out));
                java.nio.file.Files.delete(backup.toPath());
            }catch(Exception restoreFailure){error.addSuppressed(restoreFailure);}
            throw error;
        }finally{Crypto.wipe(rawKey);}
    }

    private void integrityCheck() throws IOException {
        if(exists("PRAGMA cipher_integrity_check")||!"ok".equals(text("PRAGMA quick_check")))
            throw new IOException("VAULT_DATABASE_CHECK_FAILED");
    }

    private void migrateFromUnversioned(Context context) throws Exception {
        String schema;
        try(InputStream input=context.getAssets().open("vault-schema.sql");ByteArrayOutputStream output=new ByteArrayOutputStream()){
            byte[] buffer=new byte[4096];int count;while((count=input.read(buffer))!=-1)output.write(buffer,0,count);
            schema=new String(output.toByteArray(),StandardCharsets.UTF_8);
        }
        for(String sql:schema.split(";"))if(!sql.trim().isEmpty())database.execSQL(sql);
        database.execSQL("CREATE TABLE IF NOT EXISTS signal_kyber_used(prekey_id INTEGER NOT NULL,signed_prekey_id INTEGER NOT NULL,base_key BLOB NOT NULL,PRIMARY KEY(prekey_id,signed_prekey_id,base_key))");
        database.execSQL("CREATE TABLE IF NOT EXISTS access_claim(singleton INTEGER PRIMARY KEY CHECK(singleton=1),request_id TEXT NOT NULL,username TEXT NOT NULL,token TEXT NOT NULL)");
        database.execSQL("CREATE TABLE IF NOT EXISTS consumer_profile(singleton INTEGER PRIMARY KEY CHECK(singleton=1),display_name TEXT NOT NULL,status_line TEXT NOT NULL)");
        database.execSQL("CREATE TABLE IF NOT EXISTS peer_profiles(contact_id TEXT PRIMARY KEY,display_name TEXT NOT NULL,status_line TEXT NOT NULL)");
        database.execSQL("CREATE TABLE IF NOT EXISTS message_links(message_id TEXT PRIMARY KEY REFERENCES messages(message_id) ON DELETE CASCADE,remote_id TEXT NOT NULL)");
        database.execSQL("CREATE TABLE IF NOT EXISTS control_outbox(envelope_id TEXT PRIMARY KEY,contact_id TEXT NOT NULL,mailbox_id TEXT NOT NULL,ciphertext TEXT NOT NULL,created_at INTEGER NOT NULL)");
        if(!hasColumn("control_outbox","expires_at"))database.execSQL("ALTER TABLE control_outbox ADD COLUMN expires_at INTEGER");
        database.execSQL("CREATE TABLE IF NOT EXISTS message_privacy(kind TEXT PRIMARY KEY CHECK(kind IN ('typing','read_receipt')))");
        database.execSQL("CREATE TABLE IF NOT EXISTS session_pin(singleton INTEGER PRIMARY KEY CHECK(singleton=1),salt BLOB NOT NULL,digest BLOB NOT NULL)");
        database.execSQL("CREATE TABLE IF NOT EXISTS signal_sender_keys(sender TEXT NOT NULL,distribution_id TEXT NOT NULL,record BLOB NOT NULL,PRIMARY KEY(sender,distribution_id))");
        database.execSQL("CREATE TABLE IF NOT EXISTS outbox_envelopes(envelope_id TEXT PRIMARY KEY,recipient_uid TEXT NOT NULL,envelope_type TEXT NOT NULL,serialized_encrypted_payload BLOB NOT NULL,created_at INTEGER NOT NULL,expires_at INTEGER NOT NULL)");
        database.execSQL("CREATE TABLE IF NOT EXISTS processed_envelope_ids(envelope_id TEXT PRIMARY KEY,received_at INTEGER NOT NULL)");
        database.execSQL("CREATE TABLE IF NOT EXISTS contact_routing(contact_id TEXT PRIMARY KEY,receive_secret BLOB NOT NULL,send_secret BLOB)");
        database.execSQL("CREATE TABLE IF NOT EXISTS tor_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),private_key TEXT NOT NULL,onion TEXT NOT NULL)");
        database.execSQL("CREATE TABLE IF NOT EXISTS contact_revocations(contact_id TEXT PRIMARY KEY,device_id TEXT NOT NULL UNIQUE,blocked INTEGER NOT NULL CHECK(blocked IN (0,1)))");
        database.execSQL("CREATE TABLE IF NOT EXISTS peer_onions(device_id TEXT PRIMARY KEY,contact_id TEXT NOT NULL,onion TEXT NOT NULL,auth_key TEXT NOT NULL,invite TEXT NOT NULL)");
        database.execSQL("CREATE TABLE IF NOT EXISTS tor_request_nonces(sender TEXT NOT NULL,nonce TEXT NOT NULL,expires_at INTEGER NOT NULL,PRIMARY KEY(sender,nonce))");
        database.execSQL("CREATE INDEX IF NOT EXISTS tor_request_nonce_expiry ON tor_request_nonces(expires_at)");
        database.execSQL("CREATE TABLE IF NOT EXISTS tor_inbox(envelope_id TEXT PRIMARY KEY,envelope TEXT NOT NULL)");
        database.execSQL("CREATE TABLE IF NOT EXISTS tor_attachment_links(attachment_id TEXT PRIMARY KEY,blob_id TEXT NOT NULL)");
        database.execSQL("CREATE TABLE IF NOT EXISTS tor_blobs(blob_id TEXT PRIMARY KEY,chunk_count INTEGER NOT NULL,total_size INTEGER NOT NULL,created_at INTEGER NOT NULL)");
        database.execSQL("CREATE TABLE IF NOT EXISTS tor_chunks(blob_id TEXT NOT NULL REFERENCES tor_blobs(blob_id) ON DELETE CASCADE,chunk_index INTEGER NOT NULL,nonce TEXT NOT NULL,ciphertext TEXT NOT NULL,PRIMARY KEY(blob_id,chunk_index))");
        database.execSQL("CREATE TABLE IF NOT EXISTS tor_download_chunks(blob_id TEXT NOT NULL,chunk_index INTEGER NOT NULL,nonce TEXT NOT NULL,ciphertext TEXT NOT NULL,PRIMARY KEY(blob_id,chunk_index))");
        database.execSQL("INSERT OR IGNORE INTO processed_envelope_ids SELECT replace(envelope_id,'-',''),received_at FROM seen_envelope_ids");
        database.execSQL("CREATE TABLE IF NOT EXISTS sender_envelope_replay(sender_identity_key TEXT NOT NULL,envelope_id TEXT NOT NULL,received_at INTEGER NOT NULL,PRIMARY KEY(sender_identity_key,envelope_id))");
        database.execSQL("CREATE INDEX IF NOT EXISTS sender_envelope_replay_id ON sender_envelope_replay(envelope_id)");
        database.execSQL("CREATE TABLE IF NOT EXISTS peer_payload_versions(contact_id TEXT PRIMARY KEY REFERENCES contacts(contact_id) ON DELETE CASCADE,version INTEGER NOT NULL)");
        database.execSQL("CREATE TABLE IF NOT EXISTS signal_prekey_state(singleton INTEGER PRIMARY KEY CHECK(singleton=1),current_id INTEGER NOT NULL,rotated_at INTEGER NOT NULL,next_one_time INTEGER NOT NULL,next_pq INTEGER NOT NULL,published_id INTEGER NOT NULL,published_one_time INTEGER NOT NULL,published_pq INTEGER NOT NULL)");
        database.execSQL("CREATE TABLE IF NOT EXISTS signal_retired_prekeys(prekey_id INTEGER PRIMARY KEY,retired_at INTEGER NOT NULL)");
        if(!hasColumn("tor_blobs","last_access")){
            database.execSQL("ALTER TABLE tor_blobs ADD COLUMN last_access INTEGER NOT NULL DEFAULT 0");
            database.execSQL("UPDATE tor_blobs SET last_access=created_at");
        }
        if(!hasColumn("tor_blobs","stored_bytes")){
            database.execSQL("ALTER TABLE tor_blobs ADD COLUMN stored_bytes INTEGER NOT NULL DEFAULT 0");
            database.execSQL("UPDATE tor_blobs SET stored_bytes=((total_size+2)/3)*4+128*chunk_count");
        }
    }

    private boolean hasColumn(String table,String name){
        try(Cursor columns=query("PRAGMA table_info("+table+")")){
            while(columns.moveToNext())if(name.equals(columns.getString(1)))return true;
            return false;
        }
    }
    public SQLiteDatabase db(){if(database==null)throw new IllegalStateException("vault_locked");return database;}
    public Cursor query(String sql,String... parameters){return db().rawQuery(sql,parameters);}
    public byte[] blob(String sql,String... parameters){try(Cursor cursor=query(sql,parameters)){return cursor.moveToFirst()?cursor.getBlob(0):null;}}
    public String text(String sql,String... parameters){try(Cursor cursor=query(sql,parameters)){return cursor.moveToFirst()?cursor.getString(0):null;}}
    public boolean exists(String sql,String... parameters){try(Cursor cursor=query(sql,parameters)){return cursor.moveToFirst();}}
    public long insert(String table,ContentValues values){return db().insertOrThrow(table,null,values);}
    public void checkpoint(){try(Cursor cursor=query("PRAGMA wal_checkpoint(TRUNCATE)")){if(!cursor.moveToFirst()||cursor.getInt(0)!=0)throw new IllegalStateException("VAULT_CHECKPOINT_BUSY");}}
    @Override public void close(){if(database!=null){database.close();database=null;}}
}
