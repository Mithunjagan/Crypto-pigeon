package app.cryptopigeon.nativeclient;

import java.io.*;
import java.util.HashSet;
import java.util.Set;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.json.JSONObject;

/** Desktop-compatible authenticated attachment cache; filenames stay in SQLCipher. */
public final class NativeAttachmentCache {
    private NativeAttachmentCache(){}
    private static final byte[] MAGIC=Crypto.utf8("CPAGCM1:");
    public static void store(NativeVault vault,String id,String messageId,String filename,byte[] bytes,byte[] remoteKey) throws Exception {
        if(bytes.length>25*1024*1024||remoteKey.length!=32)throw new IllegalArgumentException("invalid_attachment");
        byte[] key=vault.attachmentKey(),filenameIv=Crypto.random(16);
        try{
            Crypto.Sealed sealed=Crypto.seal(bytes,key,"cp-local-attachment-v1:"+id);int length=sealed.ciphertext.length;
            JSONObject file=new JSONObject().put("version",1).put("nonce",Crypto.b64(sealed.nonce)).put("tag",Crypto.b64(Arrays.copyOfRange(sealed.ciphertext,length-16,length)))
                .put("ciphertext",Crypto.b64(Arrays.copyOf(sealed.ciphertext,length-16)));
            NativeIo.atomic(vault.attachmentPath(id),Crypto.concat(MAGIC,Crypto.utf8(file.toString())));Crypto.wipe(sealed.ciphertext);
            Cipher cipher=Cipher.getInstance("AES/CBC/PKCS5Padding");cipher.init(Cipher.ENCRYPT_MODE,new SecretKeySpec(key,"AES"),new IvParameterSpec(filenameIv));
            byte[] encryptedFilename=Crypto.concat(filenameIv,cipher.doFinal(Crypto.utf8(filename)));
            vault.database().db().execSQL("INSERT INTO attachments(attachment_id,message_id,encrypted_local_path,file_name_encrypted,file_size,file_hash,file_key) VALUES(?,?,?,?,?,?,?)",
                new Object[]{id,messageId,vault.attachmentPath(id).getAbsolutePath(),encryptedFilename,bytes.length,Crypto.sha256(bytes),remoteKey});
        }finally{Crypto.wipe(key,filenameIv);}
    }
    static void storeVerified(NativeVault vault,String id,JSONObject manifest,ChunkedAttachmentTransfer.ChunkFetcher chunks) throws Exception {
        storeStream(vault,id,output->ChunkedAttachmentTransfer.writeVerified(manifest,chunks,output));
    }
    static void storeStream(NativeVault vault,String id,NativeIo.FileWriter writePlaintext) throws Exception {
        byte[] key=vault.attachmentKey(),nonce=Crypto.random(12);
        try{
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE,new SecretKeySpec(key,"AES"),new javax.crypto.spec.GCMParameterSpec(128,nonce));
            cipher.updateAAD(Crypto.utf8("cp-local-attachment-v1:"+id));
            NativeIo.atomic(vault.attachmentPath(id),disk->{
                disk.write(Crypto.utf8("CPAGCM1:{\"version\":1,\"nonce\":\""+Crypto.b64(nonce)+"\",\"ciphertext\":\""));
                java.io.OutputStream encoded=java.util.Base64.getEncoder().wrap(new java.io.FilterOutputStream(disk){
                    @Override public void close() throws java.io.IOException {flush();}
                });
                try(java.io.OutputStream sink=encoded){
                    writePlaintext.write(new java.io.OutputStream(){
                        @Override public void write(int value){throw new UnsupportedOperationException();}
                        @Override public void write(byte[] bytes,int offset,int count) throws java.io.IOException {
                            byte[] encrypted=cipher.update(bytes,offset,count);
                            if(encrypted!=null)sink.write(encrypted);
                        }
                    });
                    byte[] last=cipher.doFinal();int tagOffset=last.length-16;
                    try{
                        sink.write(last,0,tagOffset);
                        sink.close();
                        disk.write(Crypto.utf8("\",\"tag\":\""+Crypto.b64(Arrays.copyOfRange(last,tagOffset,last.length))+"\"}"));
                    }finally{Crypto.wipe(last);}
                }
            });
        }finally{Crypto.wipe(key,nonce);}
    }
    interface ResponseBody {
        OutputStream start(long length) throws IOException;
    }

    /** Authenticate the same open file before publishing plaintext to the loopback response. */
    static void stream(NativeVault vault,String id,ResponseBody response) throws Exception {
        File file=vault.attachmentPath(id);
        String size=vault.database().text("SELECT file_size FROM attachments WHERE attachment_id=?",id);
        byte[] hash=vault.database().blob("SELECT file_hash FROM attachments WHERE attachment_id=?",id);
        if(size==null||hash==null||file.length()>36L*1024*1024)throw new IOException("attachment_not_found");
        long expected=Long.parseLong(size);
        byte[] key=vault.attachmentKey();
        try(FileInputStream disk=new FileInputStream(file)){
            byte[] magic=readExactly(disk,MAGIC.length);
            boolean gcm=MessageDigest.isEqual(magic,MAGIC);
            if(!gcm)disk.getChannel().position(0);
            Header header=gcm?parseCache(disk,null):null;
            MessageDigest digest=MessageDigest.getInstance("SHA-256");
            long[] written={0};
            OutputStream verifier=new OutputStream(){
                @Override public void write(int value){digest.update((byte)value);written[0]++;}
                @Override public void write(byte[] value,int offset,int length){digest.update(value,offset,length);written[0]+=length;}
            };
            decryptStream(disk,id,key,header,verifier);
            if(written[0]!=expected||!MessageDigest.isEqual(hash,digest.digest()))throw new SecurityException("attachment_integrity_failed");
            decryptStream(disk,id,key,header,response.start(expected));
        }finally{Crypto.wipe(key);}
    }

    private static byte[] readExactly(InputStream input,int length) throws IOException {
        byte[] bytes=new byte[length];
        for(int read,offset=0;offset<length;offset+=read){
            read=input.read(bytes,offset,length-offset);
            if(read<0)throw new EOFException("attachment_truncated");
        }
        return bytes;
    }

    private static final class Header {
        byte[] nonce,tag;
    }

    private static Header parseCache(InputStream disk,OutputStream ciphertext) throws IOException {
        SnapshotCodec.Parser parser=new SnapshotCodec.Parser(disk);
        Header header=new Header();
        Set<String> fields=new HashSet<>();
        parser.expect('{');
        while(parser.peekNonSpace()!='}'){
            if(!fields.isEmpty())parser.expect(',');
            String name=parser.string(16);
            if(!fields.add(name))throw new IOException("invalid_attachment_duplicate_field");
            parser.expect(':');
            switch(name){
                case "version":if(parser.number()!=1)throw new IOException("invalid_attachment_version");break;
                case "nonce":header.nonce=Crypto.unb64(parser.string(16));break;
                case "tag":header.tag=Crypto.unb64(parser.string(24));break;
                case "ciphertext":parser.base64(ciphertext);break;
                default:throw new IOException("invalid_attachment_field");
            }
        }
        parser.expect('}');
        if(fields.size()!=4||header.nonce==null||header.nonce.length!=12||header.tag==null||header.tag.length!=16||parser.peekNonSpace()!=-1)
            throw new IOException("invalid_attachment_format");
        return header;
    }

    private static void decryptStream(FileInputStream disk,String id,byte[] key,Header header,OutputStream plain) throws Exception {
        if(header==null){
            disk.getChannel().position(0);
            byte[] iv=readExactly(disk,16),buffer=new byte[8192];
            try{
                Cipher cipher=Cipher.getInstance("AES/CBC/PKCS5Padding");
                cipher.init(Cipher.DECRYPT_MODE,new SecretKeySpec(key,"AES"),new IvParameterSpec(iv));
                for(int count;(count=disk.read(buffer))!=-1;)writeAndWipe(plain,cipher.update(buffer,0,count));
                writeAndWipe(plain,cipher.doFinal());
            }finally{Crypto.wipe(iv,buffer);}
            return;
        }
        disk.getChannel().position(MAGIC.length);
        var gcm=GCMBlockCipher.newInstance(AESEngine.newInstance());
        KeyParameter parameter=new KeyParameter(key);
        byte[] scratch=new byte[8192];
        try{
            gcm.init(false,new AEADParameters(parameter,128,header.nonce,Crypto.utf8("cp-local-attachment-v1:"+id)));
            OutputStream encrypted=new OutputStream(){
                @Override public void write(int value){throw new UnsupportedOperationException();}
                @Override public void write(byte[] bytes,int offset,int count) throws IOException {
                    int length=gcm.processBytes(bytes,offset,count,scratch,0);
                    try{plain.write(scratch,0,length);}
                    finally{Crypto.wipe(scratch);}
                }
            };
            parseCache(disk,encrypted);
            encrypted.write(header.tag);
            plain.write(scratch,0,gcm.doFinal(scratch,0));
        }finally{Crypto.wipe(scratch,parameter.getKey());}
    }

    private static void writeAndWipe(OutputStream output,byte[] bytes) throws IOException {
        if(bytes!=null)try{output.write(bytes);}finally{Crypto.wipe(bytes);}
    }

    public static byte[] read(NativeVault vault,String id) throws Exception {
        File file=vault.attachmentPath(id);byte[] key=vault.attachmentKey();
        try{
            byte[] stored=NativeIo.read(file,36*1024*1024),plaintext;
            if(stored.length>=MAGIC.length&&MessageDigest.isEqual(MAGIC,Arrays.copyOf(stored,MAGIC.length))){
                JSONObject local=new JSONObject(new String(stored,MAGIC.length,stored.length-MAGIC.length,StandardCharsets.UTF_8));if(local.getInt("version")!=1)throw new IllegalArgumentException("invalid_attachment_version");
                plaintext=Crypto.unseal(Crypto.concat(Crypto.unb64(local.getString("ciphertext")),Crypto.unb64(local.getString("tag"))),key,"cp-local-attachment-v1:"+id,Crypto.unb64(local.getString("nonce")));
            }else{
                if(stored.length<32)throw new IllegalArgumentException("invalid_attachment");
                Cipher cipher=Cipher.getInstance("AES/CBC/PKCS5Padding");cipher.init(Cipher.DECRYPT_MODE,new SecretKeySpec(key,"AES"),new IvParameterSpec(Arrays.copyOf(stored,16)));plaintext=cipher.doFinal(stored,16,stored.length-16);
            }
            byte[] hash=vault.database().blob("SELECT file_hash FROM attachments WHERE attachment_id=?",id);
            String size=vault.database().text("SELECT file_size FROM attachments WHERE attachment_id=?",id);
            if(hash==null||size==null||plaintext.length!=Long.parseLong(size)||!MessageDigest.isEqual(hash,Crypto.sha256(plaintext))){Crypto.wipe(plaintext);throw new SecurityException("attachment_integrity_failed");}
            return plaintext;
        }finally{Crypto.wipe(key);}
    }
}
