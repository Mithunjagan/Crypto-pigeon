import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import crypto from 'node:crypto';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {TorOnionTransport,initializeTorSchema,p2pSigningBytes} from '../apps/local-daemon/dist/tor-transport.js';
import {Vault} from '../apps/local-daemon/dist/vault.js';
import {generateDeviceKeyPair,signChallenge} from '../packages/protocol/dist/index.js';
import {TorRecoveryWakeup} from '../apps/local-daemon/dist/tor-recovery.js';

test('Publication and resumed circuit events immediately wake queued retry, coalescing bursts',async()=>{
  const drain=async()=>{await Promise.resolve();await new Promise(setImmediate);};
  let retries=0;
  const retry=new TorRecoveryWakeup(async()=>{retries++;});
  const tor=new TorOnionTransport(()=>{throw Error('No key or DB access for control events');},()=>{throw Error('No key access');},fn=>fn());
  tor.onReady=()=>retry.wake();
  tor.onData('650 HS_DESC UPLOADED '+'a'.repeat(56)+' NO_AUTH directory\r\n650 CIRC 42 BUILT path\r\n');
  await drain();assert.equal(retries,1);
  tor.onData('650 CIRC 43 BUILT path\r\n650 HS_DESC UPLOADED '+'a'.repeat(56)+' NO_AUTH directory\r\n');
  await drain();assert.equal(retries,1);
  tor.onData('650 NETWORK_LIVENESS DOWN\r\n650 NETWORK_LIVENESS UP\r\n650 CIRC 44 BUILT path\r\n');
  await drain();assert.equal(retries,2);
  retry.wake();retry.close();tor.close();await new Promise(setImmediate);assert.equal(retries,2);
});

test('SOCKS-backed HTTP reuses the onion stream for signed envelopes and chunks',async()=>{
  const part={nonce:crypto.randomBytes(12).toString('base64'),ciphertext:crypto.randomBytes(65552).toString('base64')},sockets=new Set();
  const root=await mkdtemp(join(tmpdir(),'cp-http-unit-')),vault=new Vault(root);await vault.create(crypto.randomBytes(24).toString('hex')+'Aa1!');const db=vault.database();initializeTorSchema(db);
  const keys=generateDeviceKeyPair(),own=generateDeviceKeyPair(),device=crypto.randomUUID(),ownDevice=crypto.randomUUID(),conversation=crypto.randomUUID(),message=crypto.randomUUID(),attachment=crypto.randomBytes(16).toString('hex'),blob=crypto.randomUUID(),contact=device+'.1';
  db.prepare('INSERT INTO contacts(contact_id,username,identity_public_key,verified,identity_changed,created_at) VALUES(?,?,?,1,0,?)').run([contact,'peer',Buffer.alloc(33),Date.now()]);
  db.prepare('INSERT INTO conversations(conversation_id,contact_id,created_at) VALUES(?,?,?)').run([conversation,contact,Date.now()]);db.prepare("INSERT INTO messages(message_id,conversation_id,direction,plaintext,status) VALUES(?,?,'sent','','sent')").run([message,conversation]);
  db.prepare('INSERT INTO attachments(attachment_id,message_id,encrypted_local_path,file_name_encrypted,file_size,file_hash,file_key) VALUES(?,?,?,?,?,?,?)').run([attachment,message,'unit-cache',Buffer.alloc(32),65536,Buffer.alloc(32),Buffer.alloc(32)]);
  db.prepare('INSERT INTO peer_onions VALUES(?,?,?,?,?)').run([device,contact,'a'.repeat(56)+'.onion',keys.publicKey.toString('base64'),'public fixture']);db.prepare('INSERT INTO tor_blobs VALUES(?,?,?,?)').run([blob,1,65536,Date.now()]);db.prepare('INSERT INTO tor_attachment_links VALUES(?,?)').run([attachment,blob]);db.prepare('INSERT INTO tor_chunks VALUES(?,?,?,?)').run([blob,0,part.nonce,part.ciphertext]);
  let databaseTouches=0;
  const createRecipient=()=>{
    const peer=new TorOnionTransport(()=>{databaseTouches++;return db;},()=>({deviceId:ownDevice,privateKey:Buffer.from(own.privateKey)}),fn=>fn());
    peer.deviceId=ownDevice;peer.refreshPins();peer.initializeNonceJournal(root);return peer;
  };
  let recipient=createRecipient();
  const endpoint=http.createServer((req,res)=>void recipient.receive(req,res));
  await new Promise(r=>endpoint.listen(0,'127.0.0.1',r));
  let connections=0;const proxy=net.createServer(socket=>{connections++;sockets.add(socket);socket.on('close',()=>sockets.delete(socket));let phase=0;
    const handshake=data=>{if(phase++===0){socket.write(Buffer.from([5,0]));return;}
      assert.equal(data[3],3);socket.off('data',handshake);const upstream=net.connect(endpoint.address().port,'127.0.0.1',()=>{socket.write(Buffer.from([5,0,0,1,127,0,0,1,0,80]));socket.pipe(upstream);upstream.pipe(socket);});socket.on('close',()=>upstream.destroy());upstream.on('error',()=>socket.destroy());
    };socket.on('data',handshake);
  });await new Promise(r=>proxy.listen(0,'127.0.0.1',r));
  const tor=new TorOnionTransport(()=>{throw Error('No DB needed');},()=>({deviceId:device,privateKey:Buffer.from(keys.privateKey)}),fn=>fn());
  tor.boot=100;tor.onion='a'.repeat(56)+'.onion';tor.socksPort=proxy.address().port;
  try{
    const first=await tor.request(tor.onion,'/p2p/v1/envelopes','POST',JSON.stringify({version:1,envelopeId:crypto.randomBytes(16).toString('hex'),mailboxId:ownDevice,ciphertext:'AQID'}));
    assert.equal(first.status,200);
    assert.equal((await first.json()).accepted,true);
    const path=`/p2p/v1/attachments/${blob}/chunks/0`;
    for(let i=0;i<3;i++){
      const response=await tor.request(tor.onion,path,'GET');
      assert.equal(response.status,200);
      assert.deepEqual(await response.json(),part);
    }
    assert.equal(connections,1);
    assert.equal(db.prepare('SELECT count(*) AS n FROM tor_inbox').get().n,1);
    assert.equal(db.prepare('SELECT count(*) AS n FROM tor_request_nonces').get().n,0);

    // Use authenticated fixture traffic to exercise the durable replay gate.
    const nonce=crypto.randomBytes(16).toString('hex'),time=Date.now();
    const signature=signChallenge(keys.privateKey,p2pSigningBytes(device,time,nonce,'GET',path,'')).toString('base64');
    const headers={'X-Pigeon-Sender':device,'X-Pigeon-Time':String(time),'X-Pigeon-Nonce':nonce,'X-Pigeon-Signature':signature};
    const url=`http://127.0.0.1:${endpoint.address().port}${path}`;
    const signed=await fetch(url,{headers});
    assert.equal(signed.status,200);
    await signed.arrayBuffer();
    recipient.close();recipient=createRecipient();
    const before=databaseTouches;
    assert.equal((await fetch(url,{headers})).status,403);
    assert.equal((await fetch(url)).status,403);
    assert.equal((await fetch(url,{method:'GET',headers:{...headers,'X-Pigeon-Nonce':crypto.randomBytes(16).toString('hex')}})).status,403);
    const staleTime=time-120001,staleNonce=crypto.randomBytes(16).toString('hex');
    const staleSignature=signChallenge(keys.privateKey,p2pSigningBytes(device,staleTime,staleNonce,'GET',path,'')).toString('base64');
    assert.equal((await fetch(url,{headers:{...headers,'X-Pigeon-Time':String(staleTime),'X-Pigeon-Nonce':staleNonce,'X-Pigeon-Signature':staleSignature}})).status,422);
    const envelopes=url.replace(path,'/p2p/v1/envelopes');
    assert.equal((await fetch(envelopes,{method:'POST',body:Buffer.alloc(768*1024+1),headers})).status,413);
    assert.equal(databaseTouches,before);
  }
  finally{tor.close();recipient.close();for(const s of sockets)s.destroy();endpoint.closeAllConnections();await Promise.all([new Promise(r=>proxy.close(r)),new Promise(r=>endpoint.close(r))]);vault.lock();await rm(root,{recursive:true,force:true});}
});
