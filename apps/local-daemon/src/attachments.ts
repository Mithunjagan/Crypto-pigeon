import crypto from 'node:crypto';
import { mkdir, open, readFile, rename, unlink } from 'node:fs/promises';
import { dirname } from 'node:path';
import { z } from 'zod';
import type { Vault } from './vault.js';
import type { LocalSignalStore } from './signal-store.js';
import type { RelayClient } from './relay-client.js';
import type { AttachmentManifest } from '@crypto-pigeon/shared-types';
import { logger } from './logger.js';

const CHUNK_SIZE = 64 * 1024; // 64 KiB

export const attachmentManifestSchema = z.object({
  attachmentId: z.string().regex(/^[a-f0-9]{32}$/),
  blobId: z.string().uuid(),
  originalFilename: z.string().min(1).max(255),
  claimedMimeType: z.string().max(255),
  totalPlaintextSize: z.number().int().min(0).max(25 * 1024 * 1024),
  chunkCount: z.number().int().min(1).max(400),
  chunkSize: z.literal(CHUNK_SIZE),
  chunkNonces: z.array(z.string().refine(v => Buffer.from(v, 'base64').length === 12)).max(400),
  fullFileDigest: z.string().regex(/^[a-f0-9]{64}$/),
  attachmentKey: z.string().refine(v => Buffer.from(v, 'base64').length === 32),
  encryptionVersion: z.literal(1)
}).refine(v => v.chunkCount === Math.max(1, Math.ceil(v.totalPlaintextSize / CHUNK_SIZE)) && v.chunkNonces.length === v.chunkCount);

// Versioned authenticated local storage; legacy CBC remains readable below.
async function writeAttachmentCache(vault:Vault,id:string,writePlaintext:(write:(chunk:Buffer)=>Promise<void>)=>Promise<void>){
  const path=vault.attachmentPath(id),staged=path+'.'+crypto.randomBytes(8).toString('hex')+'.tmp';
  const nonce=crypto.randomBytes(12),key=Buffer.from(vault.getAttachmentKey());
  try{
    const cipher=crypto.createCipheriv('aes-256-gcm',key,nonce);
    cipher.setAAD(Buffer.from('cp-local-attachment-v1:'+id));
    await mkdir(dirname(path),{recursive:true,mode:0o700});
    const file=await open(staged,'wx',0o600);
    try{
      const append=async(data:string)=>{
        if(data.length&& (await file.write(data)).bytesWritten!==Buffer.byteLength(data))throw new Error('attachment_write_failed');
      };
      await append('CPAGCM1:{"version":1,"nonce":"'+nonce.toString('base64')+'","ciphertext":"');
      let tail:Buffer=Buffer.alloc(0);
      await writePlaintext(async chunk=>{
        const encoded=Buffer.concat([tail,cipher.update(chunk)]);
        const complete=encoded.length-encoded.length%3;
        await append(encoded.subarray(0,complete).toString('base64'));
        tail=encoded.subarray(complete);
      });
      await append(Buffer.concat([tail,cipher.final()]).toString('base64'));
      await append('","tag":"'+cipher.getAuthTag().toString('base64')+'"}');
      await file.sync();
    }finally{await file.close();}
    await rename(staged,path);
  }finally{
    key.fill(0);
    await unlink(staged).catch(()=>{});
  }
}

export async function cacheAttachment(vault:Vault,id:string,plaintext:Buffer){
  await writeAttachmentCache(vault,id,async write=>{
    for(let offset=0;offset<plaintext.length;offset+=CHUNK_SIZE)
      await write(plaintext.subarray(offset,offset+CHUNK_SIZE));
  });
}

export async function retryAttachmentDownloads(vault: Vault, store: LocalSignalStore, relay: RelayClient): Promise<number> {
  const rows = vault.database().prepare(`SELECT d.attachment_id, d.manifest FROM attachment_downloads d
    JOIN attachments a ON a.attachment_id=d.attachment_id JOIN messages m ON m.message_id=a.message_id
    WHERE m.disappear_at IS NULL OR m.disappear_at>? LIMIT 8`).all<{attachment_id:string;manifest:string}>([Date.now()]);
  let completed = 0;
  for (const row of rows) {
    try {
      const message = vault.database().prepare('SELECT message_id FROM attachments WHERE attachment_id=?').get<{message_id:string}>([row.attachment_id]);
      if (!message) continue;
      await downloadAttachmentToCache(vault, store, relay, attachmentManifestSchema.parse(JSON.parse(row.manifest)), message.message_id);
      completed++;
    } catch {
      logger.warn({attachmentId:row.attachment_id}, 'Attachment unavailable; durable download will retry');
    }
  }
  return completed;
}

function makeAad(attachmentId: Buffer, chunkIndex: number, totalChunkCount: number): Buffer {
  const aad = Buffer.alloc(28);
  attachmentId.copy(aad, 0);
  aad.writeUInt32BE(chunkIndex, 16);
  aad.writeUInt32BE(totalChunkCount, 20);
  aad.writeUInt32BE(1, 24); // protocolVersion = 1
  return aad;
}

// Timing-safe comparison helper
function timingSafeCompare(a: string, b: string): boolean {
  try {
    return crypto.timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
  } catch {
    return false;
  }
}

export function sanitizeFilename(filename: string): string {
  // Strip control chars, null bytes, path separators, limit to 255 chars
  return filename
    .replace(/[\0\x00-\x1F\x7F]/g, '')
    .replace(/[\\/:*?"<>|]/g, '_')
    .substring(0, 255);
}

export async function encryptAndUploadAttachment(
  vault: Vault,
  store: LocalSignalStore,
  relayClient: RelayClient,
  plaintext: Buffer,
  filename: string,
  mimeType: string
): Promise<AttachmentManifest> {
  const attachmentIdBuffer = crypto.randomBytes(16);
  const attachmentId = attachmentIdBuffer.toString('hex');
  const attachmentKey = crypto.randomBytes(32);
  const blobId = crypto.randomUUID();

  const totalSize = plaintext.length;
  const chunkCount = Math.ceil(totalSize / CHUNK_SIZE) || 1;

  const chunkNonces: string[] = [];
  const fullFileDigest=crypto.createHash('sha256').update(plaintext).digest('hex');

  try{
    // Upload metadata to relay
    const metaRes = await relayClient.request(vault, store, '/api/attachments/upload', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        blobId,
        chunkCount,
        totalSize: plaintext.length
      })
    });

    if (!metaRes.ok) {
      throw new Error(`Failed to upload attachment metadata: ${metaRes.statusText}`);
    }

    // Upload chunks to relay
    for (let i = 0; i < chunkCount; i++) {
      const part=plaintext.subarray(i*CHUNK_SIZE,(i+1)*CHUNK_SIZE);
      const nonce=crypto.randomBytes(12);
      const cipher=crypto.createCipheriv('aes-256-gcm',attachmentKey,nonce);
      cipher.setAAD(makeAad(attachmentIdBuffer,i,chunkCount));
      const ciphertext=Buffer.concat([cipher.update(part),cipher.final(),cipher.getAuthTag()]);
      const nonceBase64=nonce.toString('base64');
      chunkNonces.push(nonceBase64);
      const chunkRes = await relayClient.request(vault, store, `/api/attachments/${blobId}/chunks`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          chunkIndex: i,
          nonce: nonceBase64,
          ciphertext: ciphertext.toString("base64")
        })
      });

      if (!chunkRes.ok) {
        throw new Error(`Failed to upload attachment chunk ${i}: ${chunkRes.statusText}`);
      }
    }

    await cacheAttachment(vault, attachmentId, plaintext);
    return {
      attachmentId,
      blobId,
      originalFilename: sanitizeFilename(filename),
      claimedMimeType: mimeType,
      totalPlaintextSize: totalSize,
      chunkCount,
      chunkSize: CHUNK_SIZE,
      chunkNonces,
      fullFileDigest,
      attachmentKey: attachmentKey.toString('base64'),
      encryptionVersion: 1
    };
  }finally{attachmentKey.fill(0);}
}

export function decryptAttachmentChunk(manifest:AttachmentManifest,index:number,part:{nonce:string;ciphertext:string},key:Buffer){
  if(part.nonce!==manifest.chunkNonces[index])throw new Error('ATTACHMENT_NONCE_MISMATCH');
  const size=Math.min(CHUNK_SIZE,manifest.totalPlaintextSize-index*CHUNK_SIZE);
  const bytes=Buffer.from(part.ciphertext,'base64');
  if(bytes.length!==size+16)throw new Error('ATTACHMENT_SIZE_MISMATCH');
  const decipher=crypto.createDecipheriv('aes-256-gcm',key,Buffer.from(part.nonce,'base64'));
  decipher.setAAD(makeAad(Buffer.from(manifest.attachmentId,'hex'),index,manifest.chunkCount));
  decipher.setAuthTag(bytes.subarray(size));
  const plain=decipher.update(bytes.subarray(0,size));
  try{decipher.final();return plain;}
  catch(error){plain.fill(0);throw error;}
}

async function downloadAttachmentToCache(
  vault: Vault,
  store: LocalSignalStore,
  relayClient: RelayClient,
  manifest: AttachmentManifest,
  messageId: string
): Promise<void> {
  manifest=attachmentManifestSchema.parse(manifest);
  const key=Buffer.from(manifest.attachmentKey,'base64');
  const digest=crypto.createHash('sha256');
  try{
    await writeAttachmentCache(vault,manifest.attachmentId,async write=>{
      for(let index=0;index<manifest.chunkCount;index++){
        const response=await relayClient.request(vault,store,`/api/attachments/${manifest.blobId}/chunks/${index}`);
        if(!response.ok)throw new Error('ATTACHMENT_CHUNK_UNAVAILABLE');
        const plain=decryptAttachmentChunk(manifest,index,await response.json() as {nonce:string;ciphertext:string},key);
        try{digest.update(plain);await write(plain);}finally{plain.fill(0);}
      }
      if(!timingSafeCompare(manifest.fullFileDigest,digest.digest('hex')))throw new Error('ATTACHMENT_DIGEST_MISMATCH');
    });
  }finally{key.fill(0);}
  const db = vault.database();
  db.transaction(() => {
    const result = db.prepare('UPDATE attachments SET encrypted_local_path=? WHERE attachment_id=? AND message_id=?')
      .run([vault.attachmentPath(manifest.attachmentId), manifest.attachmentId, messageId]);
    if (result.changes !== 1) throw new Error('attachment_record_missing');
    db.prepare('DELETE FROM attachment_downloads WHERE attachment_id=?').run([manifest.attachmentId]);
  })();

  // Send blob deletion acknowledgment to relay
  const deleteRes = await relayClient.request(vault, store, `/api/attachments/${manifest.blobId}`, {
    method: 'DELETE'
  });
  if (!deleteRes.ok) {
    logger.warn({ blobId: manifest.blobId }, 'Failed to delete attachment blob from relay');
  }

}

export async function downloadAndDecryptAttachment(
  vault:Vault,store:LocalSignalStore,relay:RelayClient,manifest:AttachmentManifest,messageId:string
):Promise<Buffer>{
  await downloadAttachmentToCache(vault,store,relay,manifest,messageId);
  return (await readDecryptedAttachment(vault,manifest.attachmentId)).filedata;
}

export async function readDecryptedAttachment(vault: Vault, attachmentId: string): Promise<{ filename: string; filedata: Buffer }> {
  const db = vault.database();
  const row = db.prepare('SELECT encrypted_local_path, file_name_encrypted FROM attachments WHERE attachment_id = ?').get([attachmentId]) as any;
  if (!row) throw new Error('attachment_not_found');

  if (!row.encrypted_local_path) throw new Error('attachment_pending');
  const localFileKey = Buffer.from(vault.getAttachmentKey());
  try{
    const encryptedData = await readFile(row.encrypted_local_path);
    let filedata: Buffer;
    if (encryptedData.subarray(0,8).toString() === 'CPAGCM1:') {
      const local = JSON.parse(encryptedData.subarray(8).toString('utf8'));
      if (local.version !== 1) throw new Error('invalid_local_attachment_version');
      const decipher = crypto.createDecipheriv('aes-256-gcm', localFileKey, Buffer.from(local.nonce, 'base64'));
      decipher.setAAD(Buffer.from('cp-local-attachment-v1:' + attachmentId));
      decipher.setAuthTag(Buffer.from(local.tag, 'base64'));
      filedata = Buffer.concat([decipher.update(Buffer.from(local.ciphertext, 'base64')), decipher.final()]);
    } else {
      const decipher = crypto.createDecipheriv('aes-256-cbc', localFileKey, encryptedData.subarray(0,16));
      filedata = Buffer.concat([decipher.update(encryptedData.subarray(16)), decipher.final()]);
    }
    const integrity = db.prepare('SELECT file_hash, file_size FROM attachments WHERE attachment_id=?').get<any>([attachmentId]);
    if (filedata.length !== integrity.file_size || !crypto.timingSafeEqual(crypto.createHash('sha256').update(filedata).digest(), Buffer.from(integrity.file_hash))) {
      throw new Error('attachment_integrity_failed');
    }

    // Decrypt filename
    const fnIv = row.file_name_encrypted.slice(0, 16);
    const fnCiphertext = row.file_name_encrypted.slice(16);
    const fnDecipher = crypto.createDecipheriv('aes-256-cbc', localFileKey, fnIv);
    const filename = Buffer.concat([fnDecipher.update(fnCiphertext), fnDecipher.final()]).toString('utf8');

    return {
      filename,
      filedata
    };
  }finally{localFileKey.fill(0);}
}
