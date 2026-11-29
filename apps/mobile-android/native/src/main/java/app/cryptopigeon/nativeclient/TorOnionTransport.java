package app.cryptopigeon.nativeclient;

import app.cryptopigeon.nativeclient.transport.*;
import android.content.Context;
import android.os.SystemClock;
import android.util.Log;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import org.json.*;

/** App-owned libtor executable, cookie control, and SQLCipher-backed ephemeral v3 service. */
final class TorOnionTransport implements EnvelopeTransportRouter.Direct,AutoCloseable {
    private static final String DIAGNOSTICS_TAG="CryptoPigeonTor";
    interface Host {
        JSONObject receive(String method,String path,String sender,long time,String nonce,byte[] authenticatedKey,String body) throws Exception;
        void identity(String key,String onion) throws Exception;
        default void ready(){}
    }
    private final OnionNonceJournal nonces;
    private final Host host;private final Context context;private final String deviceId;private final byte[] authSeed;
    private final ExecutorService io=Executors.newFixedThreadPool(8);
    private final ExecutorService inbound=new ThreadPoolExecutor(4,4,0,TimeUnit.SECONDS,new SynchronousQueue<>());
    private final OnionRequestGate.Bucket globalLimit=new OnionRequestGate.Bucket(SystemClock::elapsedRealtime,192,128);
    private final Map<String,PinnedPeer> inboundPeers=new ConcurrentHashMap<>();
    private static final class PinnedPeer {
        final byte[] key;
        final OnionRequestGate.Bucket limit=new OnionRequestGate.Bucket(SystemClock::elapsedRealtime,64,32);
        PinnedPeer(byte[] key){this.key=key;}
    }
    private volatile long clockWarningUntil;
    boolean clockWarning(){return SystemClock.elapsedRealtime()<clockWarningUntil;}
    private final ScheduledExecutorService monitor=Executors.newSingleThreadScheduledExecutor();
    private final ServerSocket incoming;private final int socksPort,controlPort;private final File directory;
    private volatile boolean closed;private volatile int bootstrap;private volatile String onion="";
    private volatile boolean descriptorPublished;
    private volatile boolean controlReady,circuitReady,networkUsable=true,bridgeFallback;
    private boolean wasDeliveryReady;
    private String onionKey;
    private final boolean fallbackAvailable;
    private long lastProgress;
    private int guardFailures;
    private long lastNetworkWake=-10000;
    private long processStartedAt;
    private volatile long bootstrapElapsedMs=-1,descriptorElapsedMs=-1;
    private final java.util.concurrent.atomic.AtomicBoolean recoveryQueued=new java.util.concurrent.atomic.AtomicBoolean();
    private static final int KEEP_ALIVE_REQUESTS=32;
    private static final int KEEP_ALIVE_MILLIS=3000;
    private final ArrayDeque<PeerConnection> idlePeers=new ArrayDeque<>();
    private final Set<Socket> outgoingSockets=ConcurrentHashMap.newKeySet();
    private final Set<Socket> activeSockets=ConcurrentHashMap.newKeySet();
    private final Object processLock=new Object();
    private volatile Process process;private volatile Socket control;private BufferedReader controlInput;private BufferedWriter controlOutput;
    private static void stopProcess(Process owner){
        if(owner==null)return;owner.destroy();
        try{if(!owner.waitFor(2,TimeUnit.SECONDS)){owner.destroyForcibly();owner.waitFor(2,TimeUnit.SECONDS);}}
        catch(InterruptedException interrupted){owner.destroyForcibly();Thread.currentThread().interrupt();}
    }
    TorOnionTransport(Context context,File root,String deviceId,byte[] pkcs8,String savedKey,String savedOnion,OnionNonceJournal nonces,List<String> bridges,boolean fallbackAvailable,Host host) throws Exception {
        this.nonces=nonces;this.fallbackAvailable=fallbackAvailable;
        this.host=host;this.context=context.getApplicationContext();this.deviceId=deviceId;authSeed=Arrays.copyOfRange(pkcs8,pkcs8.length-32,pkcs8.length);
        String binary=executable(context,"libtor.so").getAbsolutePath();
        directory=new File(root,"tor");if(!directory.isDirectory()&&!directory.mkdirs())throw new IOException("TOR_STORAGE_UNAVAILABLE");
        socksPort=freePort();controlPort=freePort();incoming=new ServerSocket(0,16,InetAddress.getByName("127.0.0.1"));
        Thread accept=new Thread(()->{while(!closed)try{Socket socket=incoming.accept();activeSockets.add(socket);if(closed){socket.close();activeSockets.remove(socket);return;}try{inbound.execute(()->receive(socket));}catch(RejectedExecutionException rejected){socket.close();activeSockets.remove(socket);if(closed)return;}}catch(IOException stopped){if(closed)return;}},"cp-onion-http");accept.setDaemon(true);accept.start();
        io.execute(()->{try{start(binary,savedKey,savedOnion,bridges);}catch(Exception failed){if(!closed)Log.w(DIAGNOSTICS_TAG,"tor_start_failed");close();}});
    }
    static File executable(Context context,String name) throws IOException {
        File dir=new File(context.getApplicationInfo().nativeLibraryDir).getCanonicalFile();
        File binary=new File(dir,name).getCanonicalFile();
        if(!dir.equals(binary.getParentFile())||!name.matches("lib[a-z0-9_]+\\.so")||
            !binary.isFile()||!binary.canExecute())throw new IOException("TOR_NATIVE_EXECUTABLE_UNAVAILABLE");
        return binary;
    }
    private static int freePort() throws IOException {try(ServerSocket server=new ServerSocket(0,1,InetAddress.getByName("127.0.0.1"))){return server.getLocalPort();}}
    private void start(String binary,String key,String savedOnion,List<String> bridges) throws Exception {
        File cookie=new File(directory,"control.cookie");
        processStartedAt=lastProgress=SystemClock.elapsedRealtime();
        Log.i(DIAGNOSTICS_TAG,"bootstrap percent=0 elapsed_ms=0");
        List<String> args=new ArrayList<>(Arrays.asList(binary,"--DataDirectory",directory.getAbsolutePath(),"--SocksPort","127.0.0.1:"+socksPort,"--ControlPort","127.0.0.1:"+controlPort,"--CookieAuthentication","1","--CookieAuthFile",cookie.getAbsolutePath(),"--Log","err stdout","--SafeLogging","1"));
        if(!bridges.isEmpty()){
            File plugin=executable(context,"liblyrebird.so");
            Collections.addAll(args,"--UseBridges","1","--ClientTransportPlugin","obfs4,snowflake,webtunnel exec "+plugin.getAbsolutePath());
            for(String line:bridges)Collections.addAll(args,"--Bridge",line);
        }
        synchronized(processLock){
            if(closed)return;
            process=new ProcessBuilder(args).redirectErrorStream(true).redirectOutput(new File("/dev/null")).start();
        }
        for(int i=0;i<100&&!closed;i++){
            try{if(!cookie.isFile())throw new IOException();control=new Socket();control.connect(new InetSocketAddress("127.0.0.1",controlPort),500);break;}catch(IOException retry){if(control!=null)control.close();control=null;Thread.sleep(200);}
        }
        if(closed||control==null)throw new IOException("TOR_START_FAILED");control.setSoTimeout(10000);
        controlInput=new BufferedReader(new InputStreamReader(control.getInputStream(),StandardCharsets.US_ASCII));controlOutput=new BufferedWriter(new OutputStreamWriter(control.getOutputStream(),StandardCharsets.US_ASCII));
        byte[] cookieBytes;try(InputStream input=new FileInputStream(cookie)){cookieBytes=NativeIo.read(input,64);}
        try{command("AUTHENTICATE "+Crypto.hex(cookieBytes));}finally{Crypto.wipe(cookieBytes);}
        command("SETEVENTS STATUS_CLIENT HS_DESC CIRC NETWORK_LIVENESS");
        List<String> answer=command("ADD_ONION "+(key==null?"NEW:ED25519-V3":key)+" Port=80,127.0.0.1:"+incoming.getLocalPort());
        String address=null,secret=null;
        for(String line:answer){if(line.startsWith("250-ServiceID="))address=line.substring(14)+".onion";if(line.startsWith("250-PrivateKey="))secret=line.substring(15);}
        if(address==null||!address.matches("[a-z2-7]{56}\\.onion")||savedOnion!=null&&!savedOnion.equals(address))throw new IOException("TOR_IDENTITY_MISMATCH");
        if(key==null){if(secret==null||!secret.matches("ED25519-V3:[A-Za-z0-9+/]{86}=="))throw new IOException("TOR_INVALID_KEY");host.identity(secret,address);}
        if(closed)return;onionKey=key==null?secret:key;onion=address;controlReady=true;
        monitor.scheduleWithFixedDelay(this::checkControl,0,3,TimeUnit.SECONDS);
    }
    private void checkControl(){
        try{
            synchronized(nonces){if(closed)return;nonces.prune(System.currentTimeMillis());}
            if(process==null||!process.isAlive())throw new IOException("TOR_EXITED");
            String state=String.join(" ",command("GETINFO status/bootstrap-phase status/circuit-established"));
            java.util.regex.Matcher progress=java.util.regex.Pattern.compile("PROGRESS=(\\d+)").matcher(state);
            int next=progress.find()?Math.min(100,Integer.parseInt(progress.group(1))):0;
            if(next!=bootstrap){
                lastProgress=SystemClock.elapsedRealtime();guardFailures=0;bootstrap=next;
                if(next==100&&bootstrapElapsedMs<0)bootstrapElapsedMs=lastProgress-processStartedAt;
                Log.i(DIAGNOSTICS_TAG,"bootstrap percent="+next+" elapsed_ms="+(lastProgress-processStartedAt));
            }
            boolean nextCircuit=state.contains("status/circuit-established=1");
            if(nextCircuit!=circuitReady)lastProgress=SystemClock.elapsedRealtime();
            circuitReady=nextCircuit;
            if(deliveryReady())lastProgress=SystemClock.elapsedRealtime();
            long stalledFor=SystemClock.elapsedRealtime()-lastProgress;
            if(networkUsable&&!recoveryQueued.get()&&!deliveryReady()&&(stalledFor>40_000||guardFailures>=3)){
                bridgeFallback=fallbackAvailable;
                if(bridgeFallback||stalledFor>90_000)throw new IOException("TOR_BOOTSTRAP_STALLED");
            }
            boolean ready=deliveryReady();
            if(ready&&!wasDeliveryReady)host.ready();
            wasDeliveryReady=ready;
        }catch(Exception stopped){if(!closed)Log.w(DIAGNOSTICS_TAG,"tor_monitor_stopped");close();}
    }
    void probe(){
        if(!closed&&controlReady)try{monitor.execute(this::checkControl);}catch(RejectedExecutionException stopped){}
    }
    boolean bridgeFallback(){return bridgeFallback;}
    boolean deliveryReady(){return live()&&networkUsable&&circuitReady&&!recoveryQueued.get()&&published();}
    void networkUnavailable(){
        networkUsable=false;descriptorPublished=false;
        evictOutbound();
    }
    private void evictOutbound(){
        synchronized(idlePeers){idlePeers.clear();}
        for(Socket socket:outgoingSockets)closePeerSocket(socket);
    }
    void networkChanged(){
        if(closed)return;
        evictOutbound();
        networkUsable=true;
        descriptorPublished=false;
        if(!recoveryQueued.compareAndSet(false,true))return;
        try{monitor.execute(this::recoverNetwork);}catch(RejectedExecutionException stopped){recoveryQueued.set(false);}
    }
    private void recoverNetwork(){
        if(closed||!networkUsable){recoveryQueued.set(false);return;}
        long delay=NetworkHandover.recoveryDelayMillis(controlReady,SystemClock.elapsedRealtime()-lastNetworkWake);
        if(delay>0){monitor.schedule(this::recoverNetwork,delay,TimeUnit.MILLISECONDS);return;}
        try{
            wasDeliveryReady=false;circuitReady=false;command("SETCONF DisableNetwork=0");command("SIGNAL NEWNYM");
            command("DEL_ONION "+onion.substring(0,56));
            descriptorPublished=false;lastProgress=SystemClock.elapsedRealtime();guardFailures=0;
            command("ADD_ONION "+onionKey+" Port=80,127.0.0.1:"+incoming.getLocalPort());
            long completed=SystemClock.elapsedRealtime();
            Log.i(DIAGNOSTICS_TAG,"newnym elapsed_ms="+(completed-processStartedAt)+" since_previous_ms="+(lastNetworkWake<0?-1:completed-lastNetworkWake));
            lastNetworkWake=completed;
        }
        catch(IOException unavailable){close();}
        finally{recoveryQueued.set(false);}
    }
    private synchronized List<String> command(String text) throws IOException {
        if(closed||controlOutput==null)throw new IOException("TOR_CLOSED");controlOutput.write(text+"\r\n");controlOutput.flush();
        List<String> lines=new ArrayList<>();String line;while((line=controlInput.readLine())!=null){if(line.length()>8192||lines.size()>100)throw new IOException("TOR_CONTROL_INVALID");if(line.startsWith("650")){
            if(!onion.isEmpty()&&line.startsWith("650 HS_DESC UPLOADED "+onion.replace(".onion",""))){
                if(!descriptorPublished)Log.i(DIAGNOSTICS_TAG,"descriptor_published elapsed_ms="+(SystemClock.elapsedRealtime()-processStartedAt));
                if(descriptorElapsedMs<0)descriptorElapsedMs=SystemClock.elapsedRealtime()-processStartedAt;
                descriptorPublished=true;
            }
            if(line.startsWith("650 NETWORK_LIVENESS DOWN")&&circuitReady){
                circuitReady=false;lastProgress=SystemClock.elapsedRealtime();
            }
            if(line.startsWith("650 STATUS_CLIENT WARN BOOTSTRAP")&&
                (line.contains("TAG=conn")||line.contains("REASON=CONNECTREFUSED")))guardFailures++;
            continue;
        }lines.add(line);if(line.matches("[0-9]{3} .*")){if(!line.startsWith("250 "))throw new IOException("TOR_CONTROL_FAILED");return lines;}}throw new EOFException();
    }
    int bootstrap(){return bootstrap;}String address(){if(onion.isEmpty())throw new IllegalStateException("TOR_NOT_READY");return onion;}
    boolean live(){return !closed&&bootstrap==100&&!onion.isEmpty();}boolean stopped(){return closed;}
    boolean published(){return !closed&&descriptorPublished;}
    long bootstrapElapsedMs(){return bootstrapElapsedMs;}
    long descriptorElapsedMs(){return descriptorElapsedMs;}
    public String transportName(){return "DIRECT_TOR_P2P";}
    public boolean isKnownOffline(String peer){return false;}
    public boolean isReadyForPeer(String peer){return deliveryReady();}
    public void connectPeer(String peer){}
    private final Map<String,String> peers=new ConcurrentHashMap<>();
    void peer(String device,String onion){if(!onion.matches("[a-z2-7]{56}\\.onion"))throw new IllegalArgumentException("INVALID_ONION");peers.put(device,onion);}
    void pin(String device,String onion,String encodedKey){peer(device,onion);byte[] key=Crypto.unb64(encodedKey);inboundPeers.compute(device,(id,old)->old!=null&&Arrays.equals(old.key,key)?old:new PinnedPeer(key));}
    public CompletableFuture<TransportSendResult> sendEnvelope(EncryptedEnvelopePacket packet,long timeout){
        String peer=peers.get(packet.recipientUid);
        if(peer==null||!deliveryReady())return CompletableFuture.completedFuture(new TransportSendResult(false,transportName()));
        try{return CompletableFuture.supplyAsync(()->{try{
            JSONObject wire=new JSONObject().put("version",1).put("envelopeId",packet.envelopeId).put("mailboxId",packet.recipientUid).put("ciphertext",Crypto.b64(packet.serializedEncryptedPayload()));
            JSONObject ack=request(peer,"POST","/p2p/v1/envelopes",wire.toString(),(int)Math.min(90000,timeout));
            return new TransportSendResult(ack.optBoolean("accepted"),transportName());
        }catch(Exception offline){return new TransportSendResult(false,transportName());}},io);}
        catch(RejectedExecutionException stopped){return CompletableFuture.completedFuture(new TransportSendResult(false,transportName()));}
    }
    static byte[] signingBytes(String device,long time,String nonce,String method,String path,String body) throws Exception {
        return OnionRequestGate.signingBytes(device,time,nonce,method,path,body);
    }
    private static final class PeerConnection {
        final Socket socket;
        final String onion;
        final InputStream in;
        final OutputStream out;
        long expiresAt;

        PeerConnection(Socket socket,String onion) throws IOException {
            this.socket=socket;this.onion=onion;
            in=new BufferedInputStream(socket.getInputStream());
            out=socket.getOutputStream();
        }
    }

    private void closePeerSocket(Socket socket){
        try{socket.close();}catch(IOException ignored){}
        activeSockets.remove(socket);
        outgoingSockets.remove(socket);
    }

    private PeerConnection connectPeer(String onion,int timeout,boolean reuse) throws IOException {
        if(reuse)synchronized(idlePeers){
            Iterator<PeerConnection> entries=idlePeers.iterator();
            while(entries.hasNext()){
                PeerConnection peer=entries.next();
                if(peer.socket.isClosed()||peer.expiresAt<=SystemClock.elapsedRealtime()){
                    entries.remove();
                    closePeerSocket(peer.socket);
                }else if(peer.onion.equals(onion)){
                    entries.remove();
                    peer.socket.setSoTimeout(timeout);
                    return peer;
                }
            }
        }
        Socket socket=new Socket();
        try{
            activeSockets.add(socket);outgoingSockets.add(socket);
            if(closed||!networkUsable||recoveryQueued.get())throw new IOException("TOR_CLOSED");
            socket.connect(new InetSocketAddress("127.0.0.1",socksPort),5000);
            socket.setSoTimeout(timeout);
            PeerConnection peer=new PeerConnection(socket,onion);
            // SOCKS domain form keeps onion addresses out of system DNS.
            peer.out.write(new byte[]{5,1,0});peer.out.flush();
            if(peer.in.read()!=5||peer.in.read()!=0)throw new IOException("SOCKS_AUTH_FAILED");
            byte[] name=onion.getBytes(StandardCharsets.US_ASCII);
            peer.out.write(new byte[]{5,1,0,3,(byte)name.length});peer.out.write(name);peer.out.write(new byte[]{0,80});peer.out.flush();
            if(peer.in.read()!=5||peer.in.read()!=0||peer.in.read()!=0)throw new IOException("TOR_PEER_OFFLINE");
            int type=peer.in.read(),length=type==1?4:type==4?16:type==3?peer.in.read():-1;
            if(length<0)throw new IOException("SOCKS_INVALID");
            read(peer.in,length+2);
            return peer;
        }catch(IOException failure){closePeerSocket(socket);throw failure;}
    }

    private boolean recyclePeer(PeerConnection peer){
        synchronized(idlePeers){
            if(closed||!networkUsable||recoveryQueued.get()||peer.socket.isClosed()||idlePeers.size()>=2)return false;
            peer.expiresAt=SystemClock.elapsedRealtime()+2000;
            idlePeers.addLast(peer);
            return true;
        }
    }

    JSONObject request(String onion,String method,String path,String body,int timeout) throws Exception {
        if(!live()||!onion.matches("[a-z2-7]{56}\\.onion")||!path.startsWith("/p2p/v1/"))throw new IOException("TOR_NOT_READY");
        boolean reuse="GET".equals(method)&&OnionRequestGate.CHUNK_PATH.matcher(path).matches();
        try(PigeonForegroundService.ActivityLease lease=PigeonForegroundService.packet(context)){
            PeerConnection peer=connectPeer(onion,Math.max(1000,timeout),reuse);
            boolean recycled=false;
            try{
                long time=System.currentTimeMillis();String nonce=Crypto.hex(Crypto.random(16));String signature;
                synchronized(authSeed){if(closed)throw new IOException("TOR_CLOSED");signature=Crypto.b64(Crypto.edSign(authSeed,signingBytes(deviceId,time,nonce,method,path,body)));}
                byte[] bytes=Crypto.utf8(body);
                String header=method+" "+path+" HTTP/1.1\r\nHost: "+onion+"\r\nContent-Type: application/json\r\nContent-Length: "+bytes.length+"\r\nX-Pigeon-Sender: "+deviceId+"\r\nX-Pigeon-Time: "+time+"\r\nX-Pigeon-Nonce: "+nonce+"\r\nX-Pigeon-Signature: "+signature+"\r\nConnection: "+(reuse?"keep-alive":"close")+"\r\n\r\n";
                peer.out.write(header.getBytes(StandardCharsets.US_ASCII));peer.out.write(bytes);peer.out.flush();
                String status=line(peer.in);
                if(status!=null&&status.matches("HTTP/1\\.[01] 422 .*")){clockWarningUntil=SystemClock.elapsedRealtime()+120000;throw new IOException("PEER_CLOCK_SKEW");}
                if(status==null||!status.matches("HTTP/1\\.[01] 200 .*"))throw new IOException("PEER_REJECTED");
                Map<String,String> headers=headers(peer.in);
                int size=Integer.parseInt(headers.getOrDefault("content-length","-1"));
                if(size<0||size>192*1024||headers.containsKey("transfer-encoding"))throw new IOException("INVALID_RESPONSE");
                JSONObject result=new JSONObject(new String(read(peer.in,size),StandardCharsets.UTF_8));
                recycled=reuse&&"keep-alive".equalsIgnoreCase(headers.get("connection"))&&recyclePeer(peer);
                return result;
            }finally{if(!recycled)closePeerSocket(peer.socket);}
        }
    }
    private void receive(Socket socket){
        try(Socket client=socket){
            client.setSoTimeout(15000);
            InputStream in=new BufferedInputStream(client.getInputStream());
            OutputStream out=client.getOutputStream();
            for(int index=0;index<KEEP_ALIVE_REQUESTS;index++){
                client.setSoTimeout(index==0?15000:KEEP_ALIVE_MILLIS);
                long deadline=SystemClock.elapsedRealtime()+45000;
                InputStream bounded=new FilterInputStream(in){
                    private void check() throws IOException {if(SystemClock.elapsedRealtime()>deadline)throw new SocketTimeoutException();}
                    @Override public int read() throws IOException {check();return super.read();}
                    @Override public int read(byte[] bytes,int offset,int count) throws IOException {check();return super.read(bytes,offset,count);}
                };
                String first=line(bounded);if(first==null)return;
                if(!globalLimit.take()){reply(out,"429 Too Many Requests",new byte[0],false);return;}
                try{
                    String[] parts=first.split(" ",-1);
                    if(parts.length!=3||!"HTTP/1.1".equals(parts[2]))throw new IOException();
                    int limit=OnionRequestGate.bodyLimit(parts[0],parts[1]);if(limit<0)throw new IOException();
                    Map<String,String> headers=headers(bounded);if(headers.containsKey("transfer-encoding"))throw new IOException();
                    String sender=headers.getOrDefault("x-pigeon-sender",""),nonce=headers.get("x-pigeon-nonce"),signature=headers.get("x-pigeon-signature");
                    PinnedPeer peer=inboundPeers.get(sender);
                    if(peer==null||!OnionRequestGate.validHeaders(nonce,signature))throw new SecurityException();
                    long time=Long.parseLong(headers.getOrDefault("x-pigeon-time","0"));
                    int size=Integer.parseInt(headers.getOrDefault("content-length",limit==0?"0":"-1"));
                    if(size<0||(limit>0&&size==0))throw new IOException();
                    if(size>limit){reply(out,"413 Content Too Large",new byte[0],false);return;}
                    String body=StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(read(bounded,size))).toString();
                    if(!OnionRequestGate.authenticated(peer.key,signature,sender,time,nonce,parts[0],parts[1],body))throw new SecurityException();
                    if(!peer.limit.take()){reply(out,"429 Too Many Requests",new byte[0],false);return;}
                    long now=System.currentTimeMillis();
                    if(!OnionRequestGate.inWindow(now,time)){reply(out,"422 Unprocessable Content",new byte[0],false);return;}
                    synchronized(nonces){
                        if(closed||inboundPeers.get(sender)!=peer||!nonces.claim(sender,nonce,time,now))
                            throw new SecurityException("REPLAYED_REQUEST");
                    }
                    boolean keepAlive=parts[0].equals("GET")&&index+1<KEEP_ALIVE_REQUESTS&&"keep-alive".equalsIgnoreCase(headers.get("connection"));
                    try(PigeonForegroundService.ActivityLease lease=PigeonForegroundService.packet(context)){
                        JSONObject result=host.receive(parts[0],parts[1],sender,time,nonce,peer.key,body);
                        reply(out,"200 OK",Crypto.utf8(result.toString()),keepAlive);
                    }
                    if(!keepAlive)return;
                }catch(Exception invalid){reply(out,"403 Forbidden",new byte[0],false);return;}
            }
        }catch(IOException stopped){}finally{activeSockets.remove(socket);}
    }
    private static void reply(OutputStream out,String status,byte[] body,boolean keepAlive) throws IOException {
        String connection=keepAlive?"keep-alive":"close";
        out.write(("HTTP/1.1 "+status+"\r\nContent-Type: application/json\r\nContent-Length: "+body.length+"\r\nCache-Control: no-store\r\nConnection: "+connection+"\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
        out.write(body);out.flush();
    }
    private static Map<String,String> headers(InputStream in) throws IOException {Map<String,String> headers=new HashMap<>();String next;int size=0;while((next=line(in))!=null&&!next.isEmpty()){size+=next.length();int colon=next.indexOf(':');if(size>16384||colon<=0)throw new IOException();if(headers.put(next.substring(0,colon).toLowerCase(Locale.ROOT),next.substring(colon+1).trim())!=null)throw new IOException();}return headers;}
    private static String line(InputStream in) throws IOException {ByteArrayOutputStream out=new ByteArrayOutputStream();int c;while((c=in.read())!=-1){if(c=='\n')break;if(c!='\r')out.write(c);if(out.size()>8192)throw new IOException();}return c<0&&out.size()==0?null:out.toString("US-ASCII");}
    private static byte[] read(InputStream in,int length) throws IOException {byte[] bytes=new byte[length];int offset=0,n;while(offset<length){n=in.read(bytes,offset,length-offset);if(n<0)throw new EOFException();offset+=n;}return bytes;}
    public void close(){synchronized(nonces){if(closed)return;closed=true;}bootstrap=0;onion="";try{incoming.close();}catch(Exception ignored){}for(Socket socket:activeSockets)try{socket.close();}catch(Exception ignored){}activeSockets.clear();synchronized(idlePeers){idlePeers.clear();}try{if(control!=null)control.close();}catch(Exception ignored){}synchronized(processLock){stopProcess(process);}monitor.shutdownNow();inbound.shutdownNow();io.shutdownNow();synchronized(authSeed){Crypto.wipe(authSeed);}peers.clear();inboundPeers.clear();}
}
