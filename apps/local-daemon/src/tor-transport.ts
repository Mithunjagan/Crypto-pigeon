import crypto from 'node:crypto';
import net from 'node:net';
import http from 'node:http';
import { spawn, type ChildProcess } from 'node:child_process';
import { mkdirSync, existsSync, readFileSync, openSync, closeSync, writeSync, fsyncSync, fstatSync, ftruncateSync, renameSync, unlinkSync } from 'node:fs';
import { dirname, join } from 'node:path';
import type { Database } from '@signalapp/sqlcipher';
import { signChallenge, verifyChallenge, envelopeSchema } from '@crypto-pigeon/protocol';

export type TorMode = 'DIRECT_TOR_P2P' | 'HYBRID_TOR_RELAY' | 'RELAY_ONLY';
export const onionPattern = /^[a-z2-7]{56}\.onion$/;
export function torErrorCode(error:unknown){const code=(error as any)?.code;if(typeof code==='string'&&/^[A-Z0-9_]{1,64}$/.test(code))return code;return error instanceof Error&&/^[A-Z0-9_]{1,64}$/.test(error.message)?error.message:'TOR_REQUEST_FAILED';}
export function p2pSigningBytes(sender:string,time:number,nonce:string,method:string,path:string,body:string) {
  return Buffer.from(JSON.stringify(['cp-onion-request-v1',sender,time,nonce,method,path,body]));
}
const CLOCK_WINDOW_MS = 120_000;
const NONCE_RETENTION_MS = 240_000;
const CHUNK_PATH = /^\/p2p\/v1\/attachments\/([a-f0-9-]{36})\/chunks\/([0-9]{1,3})$/;

class RequestBucket {
  private tokens: number;
  private last = performance.now();

  constructor(private burst: number, private perSecond: number) { this.tokens = burst; }

  take() {
    const now = performance.now();
    this.tokens = Math.min(this.burst, this.tokens + (now - this.last) * this.perSecond / 1000);
    this.last = now;
    if (this.tokens < 1) return false;
    this.tokens--;
    return true;
  }
}

const NONCE_RECORD_BYTES=40;
const MAX_NONCES=65_536;

class NonceJournal {
  private seen=new Map<string,number>();
  private records=0;

  constructor(private path:string,now:number){
    const fd=openSync(path,'a+',0o600);
    try{
      const size=fstatSync(fd).size;
      if(size>MAX_NONCES*NONCE_RECORD_BYTES)throw new Error('TOR_NONCE_JOURNAL_INVALID');
      this.records=Math.floor(size/NONCE_RECORD_BYTES);
      if(size%NONCE_RECORD_BYTES){
        ftruncateSync(fd,this.records*NONCE_RECORD_BYTES);
        fsyncSync(fd);
      }
      const bytes=readFileSync(fd);
      for(let i=0;i<bytes.length;i+=NONCE_RECORD_BYTES){
        const expires=Number(bytes.readBigInt64BE(i)),digest=bytes.toString('hex',i+8,i+40);
        if(expires>=now)this.seen.set(digest,Math.max(this.seen.get(digest)??0,expires));
      }
    }finally{closeSync(fd);}
    if(this.records!==this.seen.size)this.compact(now);
  }

  private digest(sender:string,nonce:string){
    return crypto.createHash('sha256').update(sender+':'+nonce).digest('hex');
  }

  restore(sender:string,nonce:string,expires:number,now:number){
    const digest=this.digest(sender,nonce);
    if(expires>=now&&!this.seen.has(digest))this.append(digest,expires,now);
  }

  claim(sender:string,nonce:string,time:number,now:number){
    if(Math.abs(now-time)>CLOCK_WINDOW_MS)return false;
    const digest=this.digest(sender,nonce);
    if((this.seen.get(digest)??0)>=now)return false;
    this.append(digest,now+NONCE_RETENTION_MS,now);
    return true;
  }

  prune(now:number){
    for(const expiry of this.seen.values())if(expiry<now){this.compact(now);return;}
  }

  private record(digest:string,expires:number){
    const bytes=Buffer.alloc(NONCE_RECORD_BYTES);
    bytes.writeBigInt64BE(BigInt(expires));
    bytes.write(digest,8,32,'hex');
    return bytes;
  }

  private append(digest:string,expires:number,now:number){
    if(this.records>=this.seen.size+256||this.records>=MAX_NONCES)this.compact(now);
    if(this.records>=MAX_NONCES)throw new Error('TOR_NONCE_JOURNAL_FULL');
    const fd=openSync(this.path,'r+');
    try{
      if(writeSync(fd,this.record(digest,expires),0,NONCE_RECORD_BYTES,this.records*NONCE_RECORD_BYTES)!==NONCE_RECORD_BYTES)
        throw new Error('TOR_NONCE_WRITE_FAILED');
      fsyncSync(fd);
    }finally{closeSync(fd);}
    this.seen.set(digest,expires);
    this.records++;
  }

  private compact(now:number){
    const stage=this.path+'.'+crypto.randomBytes(8).toString('hex')+'.tmp';
    try{
      const fd=openSync(stage,'wx',0o600);
      try{
        const records=Buffer.concat([...this.seen].filter(([,expiry])=>expiry>=now).map(([digest,expiry])=>this.record(digest,expiry)));
        if(writeSync(fd,records)!==records.length)throw new Error('TOR_NONCE_WRITE_FAILED');
        fsyncSync(fd);
      }finally{closeSync(fd);}
      renameSync(stage,this.path);
      for(const [digest,expiry] of this.seen)if(expiry<now)this.seen.delete(digest);
      this.records=this.seen.size;
    }finally{if(existsSync(stage))unlinkSync(stage);}
  }
}

export function parseTorBridges(text:string){
  if(text.length>8192)throw new Error('INVALID_TOR_BRIDGES');
  const lines=text.split(/\r?\n/).map(line=>line.trim().replace(/^Bridge +/,'')).filter(Boolean);
  if(lines.length>16||lines.some(line=>!(/^(?:obfs4|snowflake|webtunnel) [!-~][ -~]{0,1023}$/).test(line)||line.includes('#')))
    throw new Error('INVALID_TOR_BRIDGES');
  return lines;
}

export function torBridgePlugin(binary:string){
  return process.env.TOR_LYREBIRD??join(dirname(binary),'pluggable_transports',process.platform==='win32'?'lyrebird.exe':'lyrebird');
}

export function initializeTorSchema(db:Database) {
  db.exec(`CREATE TABLE IF NOT EXISTS tor_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),private_key TEXT NOT NULL,onion TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS tor_settings(singleton INTEGER PRIMARY KEY CHECK(singleton=1),mode TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS tor_bridges(singleton INTEGER PRIMARY KEY CHECK(singleton=1),bridges TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS peer_onions(device_id TEXT PRIMARY KEY,contact_id TEXT NOT NULL,onion TEXT NOT NULL,auth_key TEXT NOT NULL,invite TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS tor_request_nonces(sender TEXT NOT NULL,nonce TEXT NOT NULL,expires_at INTEGER NOT NULL,PRIMARY KEY(sender,nonce));
    CREATE INDEX IF NOT EXISTS tor_request_nonce_expiry ON tor_request_nonces(expires_at);
    CREATE TABLE IF NOT EXISTS tor_inbox(envelope_id TEXT PRIMARY KEY,envelope TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS tor_attachment_links(attachment_id TEXT PRIMARY KEY,blob_id TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS tor_download_chunks(blob_id TEXT NOT NULL,chunk_index INTEGER NOT NULL,nonce TEXT NOT NULL,ciphertext TEXT NOT NULL,PRIMARY KEY(blob_id,chunk_index));
    CREATE TABLE IF NOT EXISTS tor_blobs(blob_id TEXT PRIMARY KEY,chunk_count INTEGER NOT NULL,total_size INTEGER NOT NULL,created_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS tor_chunks(blob_id TEXT NOT NULL REFERENCES tor_blobs(blob_id) ON DELETE CASCADE,chunk_index INTEGER NOT NULL,nonce TEXT NOT NULL,ciphertext TEXT NOT NULL,PRIMARY KEY(blob_id,chunk_index));`);
}
export function cleanupTorSpool(db:Database){
  if(!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='tor_blobs'").get())return;
  db.prepare('DELETE FROM tor_request_nonces WHERE expires_at < ?').run([Date.now()]);
  db.exec(`DELETE FROM tor_blobs WHERE blob_id IN (SELECT l.blob_id FROM tor_attachment_links l LEFT JOIN attachments a ON a.attachment_id=l.attachment_id WHERE a.attachment_id IS NULL)
    OR (created_at<${Date.now()-86400000} AND blob_id NOT IN (SELECT blob_id FROM tor_attachment_links));
    DELETE FROM tor_attachment_links WHERE attachment_id NOT IN (SELECT attachment_id FROM attachments);
    DELETE FROM tor_download_chunks WHERE blob_id NOT IN (SELECT json_extract(manifest,'$.blobId') FROM attachment_downloads);`);
}

/** Cookie-authenticated, app-owned Tor. Onion secrets exist only in SQLCipher and Tor memory. */
export class TorOnionTransport {
  private process?:ChildProcess;
  private server?:http.Server;
  private control?:net.Socket;
  private socksPort=0;
  private timer?:ReturnType<typeof setInterval>;
  private stopped=false;
  private boot=0;
  private failure='';
  private peerEnvelopes=0;private peerChunks=0;private peerError='';
  private onion='';
  private clockWarningUntil=0;
  private nonces?:NonceJournal;
  private globalLimit=new RequestBucket(192,128);
  private pins=new Map<string,{encoded:string,key:Buffer,limit:RequestBucket}>();

  refreshPins(){
    if(this.stopped)return;
    const pins=new Map<string,{encoded:string,key:Buffer,limit:RequestBucket}>();
    for(const row of this.db().prepare('SELECT p.device_id,p.auth_key FROM peer_onions p JOIN contacts c ON c.contact_id=p.contact_id WHERE c.identity_changed=0').all<{device_id:string;auth_key:string}>()){
      const current=this.pins.get(row.device_id);
      pins.set(row.device_id,current?.encoded===row.auth_key?current:{encoded:row.auth_key,key:Buffer.from(row.auth_key,'base64'),limit:new RequestBucket(64,32)});
    }
    this.pins=pins;
  }
  private publishedServices=new Set<string>();
  private circuitReady=false;
  onReady?:()=>void;
  private deviceId='';
  private abort=new AbortController();
  private agent=new http.Agent({keepAlive:true,maxSockets:3,maxTotalSockets:8,maxFreeSockets:2});

  isStopped(){return this.stopped;}
  pruneNonces(){this.nonces?.prune(Date.now());}
  private lines='';
  private replies:string[]=[];
  private waiter?:{resolve:(lines:string[])=>void;reject:(e:Error)=>void};
  constructor(private db:()=>Database,private local:()=>{deviceId:string;privateKey:Buffer},private serialize:<T>(fn:()=>Promise<T>)=>Promise<T>) {
    this.agent.createConnection=(options,callback)=>{
      void socksConnect(this.socksPort,options.host??'',80,this.abort.signal).then(
        socket=>{if(this.stopped){socket.destroy();callback?.(new Error('TOR_CLOSED'),socket);return;}callback?.(null,socket);},
        error=>callback?.(error,undefined!),
      );
      return undefined;
    };
  }
  status(){return {activeTransport:this.boot===100&&this.onion?'Direct Tor Onion P2P':'Tor connecting',serverless:this.boot===100&&!!this.onion,bootstrapPercent:this.boot,clockSkew:performance.now()<this.clockWarningUntil,descriptorPublished:this.publishedServices.has(this.onion.replace(/\.onion$/,'')),errorCode:this.failure||undefined,peerEnvelopes:this.peerEnvelopes,peerChunks:this.peerChunks,peerError:this.peerError||undefined};}
  address(){if(!this.onion)throw new Error('TOR_NOT_READY');return this.onion;}
  private initializeNonceJournal(directory:string){
    this.nonces=new NonceJournal(join(directory,'request-nonces.bin'),Date.now());
    const now=Date.now();
    for(const row of this.db().prepare('SELECT sender,nonce,expires_at FROM tor_request_nonces WHERE expires_at>=?').all<{sender:string;nonce:string;expires_at:number}>([now]))
      this.nonces.restore(row.sender,row.nonce,row.expires_at,now);
  }
  async start(binary:string,directory:string,bridges:string[]=[]) {
    initializeTorSchema(this.db());
    this.refreshPins();
    const identity=this.local();this.deviceId=identity.deviceId;identity.privateKey.fill(0);
    mkdirSync(directory,{recursive:true,mode:0o700});
    this.initializeNonceJournal(directory);
    const plugin=torBridgePlugin(binary);
    if(bridges.length&&!existsSync(plugin))throw new Error('TOR_BRIDGE_TRANSPORT_UNAVAILABLE');
    const controlPort=await freePort();this.socksPort=await freePort();
    if(this.stopped)throw new Error('TOR_CLOSED');
    this.server=http.createServer({maxHeaderSize:16*1024,headersTimeout:15000,requestTimeout:45000,connectionsCheckingInterval:1000,keepAliveTimeout:3000},(req,res)=>{void this.receive(req,res);});
    this.server.on('checkContinue',(_req,res)=>{res.writeHead(417,{'Connection':'close','Content-Length':0});res.end();});
    this.server.maxConnections=16;
    this.server.setTimeout(15000,socket=>socket.destroy());
    await new Promise<void>((resolve,reject)=>{this.server!.once('error',reject);this.server!.listen(0,'127.0.0.1',resolve);});
    if(this.stopped){this.server.close();throw new Error('TOR_CLOSED');}
    const endpoint=(this.server.address() as net.AddressInfo).port;
    const args=['--DataDirectory',directory,'--SocksPort',`127.0.0.1:${this.socksPort}`,'--ControlPort',`127.0.0.1:${controlPort}`,'--CookieAuthentication','1','--CookieAuthFile',join(directory,'control.cookie'),'--Log','err stdout','--SafeLogging','1'];
    if(bridges.length){
      args.push('--UseBridges','1','--ClientTransportPlugin',`obfs4,snowflake,webtunnel exec ${plugin}`);
      for(const bridge of bridges)args.push('--Bridge',bridge);
    }
    this.process=spawn(binary,args,{stdio:'ignore',windowsHide:true});
    this.process.on('error',()=>{this.failure='TOR_PROCESS_START_FAILED';this.close();});this.process.on('exit',code=>{if(!this.stopped)this.failure='TOR_PROCESS_EXIT_'+code;this.close();});
    for(let i=0;i<100&&!this.stopped;i++){
      try{if(!existsSync(join(directory,'control.cookie')))throw new Error();this.control=await connect(controlPort);break;}catch{await new Promise(r=>setTimeout(r,200));}
    }
    if(this.stopped||!this.control)throw new Error('TOR_START_FAILED');
    this.control.setEncoding('utf8');this.control.on('data',data=>this.onData(String(data)));
    this.control.on('error',()=>{if(!this.stopped)this.failure='TOR_CONTROL_SOCKET_ERROR';this.close();});this.control.on('close',()=>{if(!this.stopped)this.failure='TOR_CONTROL_SOCKET_CLOSED';this.close();});
    const cookie=readFileSync(join(directory,'control.cookie'));
    try{await this.command('AUTHENTICATE '+cookie.toString('hex'));}finally{cookie.fill(0);}
    await this.command('SETEVENTS STATUS_CLIENT HS_DESC CIRC NETWORK_LIVENESS');
    const saved=await this.serialize(async()=>{if(this.stopped)throw new Error('TOR_CLOSED');return this.db().prepare('SELECT private_key,onion FROM tor_identity WHERE singleton=1').get<{private_key:string;onion:string}>();});
    const answer=await this.command(`ADD_ONION ${saved?.private_key??'NEW:ED25519-V3'} Port=80,127.0.0.1:${endpoint}`);
    const onion=answer.find(l=>l.startsWith('250-ServiceID='))?.slice(14)+'.onion';
    if(!onionPattern.test(onion))throw new Error('TOR_INVALID_SERVICE');
    if(!saved){const key=answer.find(l=>l.startsWith('250-PrivateKey='))?.slice(15);if(!key?.startsWith('ED25519-V3:'))throw new Error('TOR_INVALID_SERVICE');await this.serialize(async()=>{if(this.stopped)throw new Error('TOR_CLOSED');this.db().prepare('INSERT INTO tor_identity VALUES(1,?,?)').run([key,onion]);});}
    else if(onion!==saved.onion)throw new Error('TOR_IDENTITY_MISMATCH');
    this.onion=onion;
    const poll=async()=>{try{const reply=await this.command('GETINFO status/bootstrap-phase');const progress=reply.join(' ').match(/PROGRESS=(\d+)/);this.boot=progress?Math.min(100,Number(progress[1])):0;}catch{if(!this.stopped)this.failure='TOR_CONTROL_POLL_FAILED';this.close();}};
    await poll();this.timer=setInterval(()=>{if(!this.waiter)void poll();},3000);this.timer.unref();
  }
  private onData(chunk:string){this.lines+=chunk;let end;while((end=this.lines.indexOf('\r\n'))>=0){const line=this.lines.slice(0,end);this.lines=this.lines.slice(end+2);
    // Async 650 events can interleave with a 250 multi-line command reply.
    if(line.startsWith('650')){
      const uploaded=line.match(/^650[ -]HS_DESC UPLOADED ([a-z2-7]{56})(?:\.onion)?(?: |$)/);
      let wake=false;
      if(uploaded){wake=!this.publishedServices.has(uploaded[1]);this.publishedServices.add(uploaded[1]);}
      if(/^650[ -]NETWORK_LIVENESS DOWN/.test(line)){this.circuitReady=false;this.publishedServices.clear();}
      if(/^650[ -](?:CIRC \d+ BUILT|NETWORK_LIVENESS UP)/.test(line)&&!this.circuitReady){this.circuitReady=true;wake=true;}
      if(line.includes('BOOTSTRAP')){const progress=line.match(/PROGRESS=(\d+)/);if(progress){const next=Math.min(100,Number(progress[1]));wake ||= this.boot!==100&&next===100;this.boot=next;}}
      if(wake&&!this.stopped)queueMicrotask(()=>{if(!this.stopped)this.onReady?.();});
      continue;
    }
    this.replies.push(line);if(/^\d{3} /.test(line)){const waiter=this.waiter;this.waiter=undefined;const reply=this.replies;this.replies=[];if(line.startsWith('250 '))waiter?.resolve(reply);else waiter?.reject(new Error('TOR_CONTROL_'+line.slice(0,3)));}}}
  private command(command:string):Promise<string[]>{return new Promise((resolve,reject)=>{if(this.waiter||this.stopped){reject(new Error('TOR_CONTROL_UNAVAILABLE'));return;}const timeout=setTimeout(()=>{this.failure='TOR_CONTROL_TIMEOUT';this.waiter=undefined;reject(new Error('TOR_CONTROL_TIMEOUT'));this.close();},30000);this.waiter={resolve:lines=>{clearTimeout(timeout);resolve(lines);},reject:e=>{clearTimeout(timeout);reject(e);}};this.control!.write(command+'\r\n');});}
  private async receive(req:http.IncomingMessage,res:http.ServerResponse){
    const reject=(status:number)=>{res.writeHead(status,{'Cache-Control':'no-store','Content-Length':0,'Connection':'close'});res.end();};
    const timer=setTimeout(()=>req.destroy(),45000);
    timer.unref();
    try{
      if(this.stopped||!this.globalLimit.take()){reject(429);return;}
      const path=req.url??'',method=req.method??'';
      const envelope=method==='POST'&&path==='/p2p/v1/envelopes';
      const chunk=method==='GET'?path.match(CHUNK_PATH):null;
      if((!envelope&&!chunk)||req.headers['transfer-encoding']){reject(403);return;}
      const sender=String(req.headers['x-pigeon-sender']??''),time=Number(req.headers['x-pigeon-time']),nonce=String(req.headers['x-pigeon-nonce']??''),signature=String(req.headers['x-pigeon-signature']??'');
      const pin=this.pins.get(sender);
      if(!pin||!Number.isSafeInteger(time)||!(/^[a-f0-9]{32}$/.test(nonce))||!(/^[A-Za-z0-9+/]{86}==$/.test(signature))){reject(403);return;}
      const length=Number(req.headers['content-length']??(envelope?NaN:0)),limit=envelope?768*1024:0;
      if(!Number.isSafeInteger(length)||length<0||(envelope&&length===0)){reject(403);return;}
      if(length>limit){reject(413);return;}
      const chunks:Buffer[]=[];let size=0;
      for await(const bytes of req){size+=bytes.length;if(size>length)throw new Error('BODY_TOO_LARGE');chunks.push(bytes);}
      if(size!==length)throw new Error('INVALID_BODY_LENGTH');
      const body=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(Buffer.concat(chunks));
      if(!verifyChallenge(pin.key,p2pSigningBytes(sender,time,nonce,method,path,Buffer.from(body).toString('base64')),Buffer.from(signature,'base64')))throw new Error('UNAUTHORIZED');
      if(!pin.limit.take()){reject(429);return;}
      const receivedAt=Date.now();
      if(Math.abs(receivedAt-time)>CLOCK_WINDOW_MS){reject(422);return;}
      if(this.stopped||this.pins.get(sender)!==pin||!this.nonces?.claim(sender,nonce,time,receivedAt))throw new Error('REPLAYED_REQUEST');
      const packet=envelope?envelopeSchema.parse(JSON.parse(body)):null;
      if(packet&&(packet.mailboxId!==this.deviceId||Buffer.from(packet.ciphertext,'base64').length>512*1024))
        throw new Error('INVALID_ENVELOPE');

      const result=await this.serialize(async()=>{
        const now=Date.now();
        if(this.stopped||req.socket.destroyed||Math.abs(now-time)>CLOCK_WINDOW_MS)throw new Error('UNAUTHORIZED');
        const db=this.db();
        const peer=db.prepare('SELECT p.contact_id,p.auth_key FROM peer_onions p JOIN contacts c ON c.contact_id=p.contact_id WHERE p.device_id=? AND c.identity_changed=0').get<{contact_id:string;auth_key:string}>([sender]);
        if(!peer||peer.auth_key!==pin.encoded)throw new Error('IDENTITY_CHANGED');
        if(packet){
            db.prepare('INSERT OR IGNORE INTO tor_inbox VALUES(?,?)').run([packet.envelopeId,JSON.stringify({...packet,senderId:sender})]);
            this.peerEnvelopes++;
            return {accepted:true};
          }
          if(!chunk)throw new Error('NOT_FOUND');
          const allowed=db.prepare(`SELECT 1 FROM attachments a JOIN messages m ON m.message_id=a.message_id JOIN conversations c ON c.conversation_id=m.conversation_id
            WHERE c.contact_id=? AND m.direction='sent' AND (m.disappear_at IS NULL OR m.disappear_at>?) AND a.attachment_id IN
            (SELECT attachment_id FROM tor_attachment_links WHERE blob_id=?)`).get([peer.contact_id,now,chunk[1]]);
          if(!allowed)throw new Error('UNAUTHORIZED');
          const part=db.prepare('SELECT nonce,ciphertext FROM tor_chunks WHERE blob_id=? AND chunk_index=?').get([chunk[1],Number(chunk[2])]);
          if(!part)throw new Error('CHUNK_MISSING');
          this.peerChunks++;
          return part;
      });
      const encoded=JSON.stringify(result);res.writeHead(200,{'Content-Type':'application/json','Cache-Control':'no-store','Content-Length':Buffer.byteLength(encoded)});res.end(encoded);
    }catch(error){this.peerError=torErrorCode(error);if(!res.destroyed)reject(403);}
    finally{clearTimeout(timer);}
  }
  async request(peerOnion:string,path:string,method:string,body=''):Promise<Response>{
    if(!onionPattern.test(peerOnion)||!path.startsWith('/p2p/v1/')||this.stopped||this.boot!==100)throw new Error('TOR_NOT_READY');
    return new Promise<Response>((resolve,reject)=>{
      const request=http.request({host:peerOnion,port:80,path,method,agent:this.agent},response=>{
        const chunks:Buffer[]=[];
        let size=0;
        response.on('data',chunk=>{size+=chunk.length;if(size>192*1024){response.destroy();reject(new Error('BODY_TOO_LARGE'));}else chunks.push(chunk);});
        response.on('end',()=>{
          if(response.statusCode===422)this.clockWarningUntil=performance.now()+CLOCK_WINDOW_MS;
          resolve(new Response(Buffer.concat(chunks),{status:response.statusCode}));
        });
        response.on('error',reject);
      });
      const deadline=setTimeout(()=>request.destroy(new Error('TOR_PEER_OFFLINE')),180000);
      deadline.unref();
      request.once('close',()=>clearTimeout(deadline));
      request.on('error',reject);
      request.once('socket',socket=>{
        // Circuit creation and waiting for an agent slot precede signing.
        try{
          if(this.stopped)throw new Error('TOR_CLOSED');
          const identity=this.local(),time=Date.now(),nonce=crypto.randomBytes(16).toString('hex');
          let signature:string;
          try{signature=signChallenge(identity.privateKey,p2pSigningBytes(identity.deviceId,time,nonce,method,path,Buffer.from(body).toString('base64'))).toString('base64');}
          finally{identity.privateKey.fill(0);}
          request.setHeader('Content-Type','application/json');
          request.setHeader('Content-Length',Buffer.byteLength(body));
          request.setHeader('X-Pigeon-Sender',identity.deviceId);
          request.setHeader('X-Pigeon-Time',time);
          request.setHeader('X-Pigeon-Nonce',nonce);
          request.setHeader('X-Pigeon-Signature',signature);
          request.setTimeout(90000,()=>request.destroy(new Error('TOR_PEER_OFFLINE')));
          request.end(body);
          socket.resume();
        }catch(error){request.destroy(error instanceof Error?error:new Error('TOR_REQUEST_FAILED'));}
      });
    });
  }
  close(){if(this.stopped)return;this.stopped=true;this.abort.abort();this.boot=0;this.onion='';clearInterval(this.timer);this.waiter?.reject(new Error('TOR_CLOSED'));this.waiter=undefined;this.control?.destroy();this.agent.destroy();this.pins.clear();this.server?.close();this.server?.closeAllConnections();this.process?.kill();}
}
async function freePort(){const server=net.createServer();await new Promise<void>((r,e)=>{server.once('error',e);server.listen(0,'127.0.0.1',r);});const port=(server.address() as net.AddressInfo).port;await new Promise<void>(r=>server.close(()=>r()));return port;}
async function connect(port:number,signal?:AbortSignal){return new Promise<net.Socket>((resolve,reject)=>{const socket=net.connect({port,host:'127.0.0.1',signal},()=>resolve(socket));socket.once('error',reject);});}
/** Explicit SOCKS domain form prevents DNS leakage or accidental clearnet fallback. */
export async function socksConnect(port:number,host:string,destinationPort:number,signal?:AbortSignal){
  if(!onionPattern.test(host))throw new Error('ONION_REQUIRED');
  const socket=await connect(port,signal);socket.setTimeout(90000,()=>socket.destroy(new Error('TOR_TIMEOUT')));
  let buffered=Buffer.alloc(0),readWaiter:(()=>void)|undefined;
  const onData=(b:Buffer)=>{buffered=Buffer.concat([buffered,b]);readWaiter?.();};socket.on('data',onData);
  let failure:Error|undefined;const onError=(e:Error)=>{failure=e;readWaiter?.();};socket.on('error',onError);
  const onClose=()=>onError(new Error('SOCKS_CLOSED'));socket.once('close',onClose);
  const read=async(n:number)=>{while(buffered.length<n){if(failure)throw failure;await new Promise<void>(r=>{readWaiter=r;});readWaiter=undefined;}const b=buffered.subarray(0,n);buffered=buffered.subarray(n);return b;};
  try{socket.write(Buffer.from([5,1,0]));const hello=await read(2);if(hello[0]!==5||hello[1]!==0)throw new Error('SOCKS_AUTH_FAILED');const name=Buffer.from(host);socket.write(Buffer.concat([Buffer.from([5,1,0,3,name.length]),name,Buffer.from([destinationPort>>8,destinationPort&255])]));const head=await read(4);if(head[0]!==5||head[1]!==0)throw new Error('TOR_PEER_OFFLINE');const length=head[3]===1?4:head[3]===4?16:head[3]===3?(await read(1))[0]:-1;if(length<0)throw new Error('SOCKS_INVALID');await read(length+2);socket.pause();socket.off('data',onData);socket.off('error',onError);socket.off('close',onClose);if(buffered.length)socket.unshift(buffered);return socket;}catch(e){socket.destroy();throw e;}
}
