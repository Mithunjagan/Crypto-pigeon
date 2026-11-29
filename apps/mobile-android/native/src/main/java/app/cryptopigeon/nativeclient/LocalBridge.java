package app.cryptopigeon.nativeclient;

import android.content.Context;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.*;
import org.json.JSONObject;

/** Authenticated loopback streaming and RPC for the packaged WebView. */
final class LocalBridge implements AutoCloseable {
    private final Context context;private final NativeEngine engine;private final ServerSocket server;
    private final ExecutorService clients=new ThreadPoolExecutor(6,6,0,TimeUnit.SECONDS,new ArrayBlockingQueue<>(16));
    static final String UI_ORIGIN="https://appassets.androidplatform.net";
    static final String TOKEN_HEADER="X-Pigeon-Local-Token";
    static final String CSP="default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; media-src 'self' blob:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
    final String token=random();
    private volatile String bootstrap=random();
    private String cookie,csrf;private long expires;
    private volatile boolean closed;final String origin;final int port;
    private final boolean serviceLifecycle;
    LocalBridge(Context context) throws Exception {
        this(context,new NativeEngine(context),true);
    }
    LocalBridge(Context context,NativeEngine engine,boolean persist) throws Exception {
        serviceLifecycle=persist;
        this.context=context.getApplicationContext();this.engine=engine;
        server=new ServerSocket();server.bind(new InetSocketAddress(InetAddress.getByName("127.0.0.1"),0),16);
        port=server.getLocalPort();origin="http://127.0.0.1:"+port;
        Thread accept=new Thread(()->{while(!closed)try{Socket socket=server.accept();try{clients.execute(()->serve(socket));}catch(RejectedExecutionException busy){socket.close();}}catch(IOException stopped){if(closed)return;}},"cp-loopback");accept.setDaemon(true);accept.start();
    }
    private static String random(){byte[] bytes=Crypto.random(32);try{return Crypto.hex(bytes);}finally{Crypto.wipe(bytes);}}
    String entry(){
        String base=(serviceLifecycle?UI_ORIGIN:origin)+"/";
        String secret=bootstrap;
        return secret==null?base:base+"#"+secret;
    }
    HttpURLConnection openUiGet(String path) throws IOException {
        if(!path.startsWith("/api/")||path.contains("\r")||path.contains("\n"))throw new IOException("INVALID_LOCAL_PATH");
        HttpURLConnection connection=(HttpURLConnection)new URL(origin+path).openConnection(Proxy.NO_PROXY);
        connection.setInstanceFollowRedirects(false);
        connection.setConnectTimeout(5000);
        connection.setReadTimeout(30_000);
        connection.setRequestProperty("Origin",UI_ORIGIN);
        connection.setRequestProperty(TOKEN_HEADER,token);
        return connection;
    }
    String attachmentName(String id) throws Exception{return engine.attachmentName(id);}
    long fileEpoch(){return engine.fileEpoch();}
    byte[] exportFile(String kind,long epoch) throws Exception{return engine.exportFile(kind,epoch);}
    void fileSaved(String kind,long epoch,android.net.Uri uri) throws Exception{engine.fileSaved(kind,epoch,uri);}
    private static boolean equal(String a,String b){return a!=null&&b!=null&&MessageDigest.isEqual(Crypto.utf8(a),Crypto.utf8(b));}
    private static String line(InputStream input) throws IOException {
        ByteArrayOutputStream out=new ByteArrayOutputStream();int value;while((value=input.read())!=-1){if(value=='\n')break;if(value!='\r')out.write(value);if(out.size()>8192)throw new IOException("header_too_large");}return value==-1&&out.size()==0?null:out.toString("US-ASCII");
    }
    private void serve(Socket socket) {
        try(Socket client=socket){client.setSoTimeout(15000);InputStream input=new BufferedInputStream(client.getInputStream());OutputStream out=client.getOutputStream();String first=line(input);if(first==null)return;
            String[] start=first.split(" ");if(start.length!=3||!"HTTP/1.1".equals(start[2]))return;String method=start[0],target=start[1];Map<String,String> headers=new HashMap<>();String next;int length=0,total=0;
            while((next=line(input))!=null&&!next.isEmpty()){total+=next.length();if(total>32768)throw new IOException("headers_too_large");int colon=next.indexOf(':');if(colon<=0)throw new IOException("invalid_header");String name=next.substring(0,colon).toLowerCase(Locale.ROOT),value=next.substring(colon+1).trim();if(headers.put(name,value)!=null)throw new IOException("duplicate_header");}
            String receivedOrigin=headers.get("origin");
            if(!("127.0.0.1:"+port).equals(headers.get("host"))||
                (serviceLifecycle?!UI_ORIGIN.equals(receivedOrigin):receivedOrigin!=null&&!origin.equals(receivedOrigin))){
                respond(out,403,"application/json",jsonError("invalid_origin_header"),null);return;
            }
            if(headers.containsKey("transfer-encoding")){respond(out,400,"application/json",jsonError("INVALID_REQUEST"),null);return;}
            if(headers.containsKey("content-length"))length=Integer.parseInt(headers.get("content-length"));if(length<0||length>36*1024*1024){respond(out,413,"application/json",jsonError("BODY_TOO_LARGE"),null);return;}
            URI uri=new URI(target);String path=uri.getRawPath();if(uri.isAbsolute()||path==null)throw new IOException("invalid_path");
            if(!path.startsWith("/api/")){
                respond(out,404,"application/json",jsonError("NOT_FOUND"),null);return;
            }
            if(serviceLifecycle&&method.equals("OPTIONS")){
                if(length!=0||!"POST".equals(headers.get("access-control-request-method"))){
                    respond(out,403,"application/json",jsonError("INVALID_PREFLIGHT"),null);return;
                }
                respond(out,200,"text/plain",new byte[0],"Access-Control-Allow-Methods: POST\r\n"+
                    "Access-Control-Allow-Headers: X-Pigeon-Local-Token, X-CSRF-Token, Content-Type, X-Pigeon-Filename, X-Pigeon-Attachment-Type\r\n"+
                    ("true".equals(headers.get("access-control-request-private-network"))?"Access-Control-Allow-Private-Network: true\r\n":""));
                return;
            }
            if(serviceLifecycle&&!equal(token,headers.get(TOKEN_HEADER.toLowerCase(Locale.ROOT)))){
                respond(out,401,"application/json",jsonError("unauthorized_local_session"),null);return;
            }
            Map<String,String> query=new HashMap<>();if(uri.getRawQuery()!=null)for(String item:uri.getRawQuery().split("&")){String[] pair=item.split("=",2);query.put(URLDecoder.decode(pair[0],"UTF-8"),pair.length==2?URLDecoder.decode(pair[1],"UTF-8"):"");}
            if(path.equals("/api/events")&&method.equals("GET")){
                synchronized(this){
                    String session=headers.getOrDefault("cookie","");String value=null;
                    for(String item:session.split(";")){String[] pair=item.trim().split("=",2);if(pair.length==2&&pair[0].equals("crypto_pigeon_session"))value=pair[1];}
                    if(System.currentTimeMillis()>=expires||cookie==null||!serviceLifecycle&&!equal(cookie,value)){respond(out,401,"application/json",jsonError("unauthorized_local_session"),null);return;}
                }
                long after=Long.parseLong(query.getOrDefault("after","0"));
                respond(out,200,"application/json",Crypto.utf8(engine.events.after(Math.max(0,after)).toString()),null);return;
            }
            synchronized(this){
                try{
                    if(path.equals("/api/bootstrap")&&method.equals("POST")){
                        if(length>4096){respond(out,413,"application/json",jsonError("BODY_TOO_LARGE"),null);return;}
                        JSONObject body=readJson(input,length);
                        if(bootstrap==null||!equal(body==null?null:body.optString("secret"),bootstrap)){respond(out,401,"application/json",jsonError("invalid_bootstrap_secret"),null);return;}
                        bootstrap=null;cookie=random();csrf=random();expires=System.currentTimeMillis()+86400000L;
                        respond(out,200,"application/json",Crypto.utf8(new JSONObject().put("csrfToken",csrf).put("vaultState",engine.state()).toString()),serviceLifecycle?null:"Set-Cookie: crypto_pigeon_session="+cookie+"; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400\r\n");return;
                    }
                    String receivedCookie=null;for(String part:headers.getOrDefault("cookie","").split(";")){String[] pair=part.trim().split("=",2);if(pair.length==2&&pair[0].equals("crypto_pigeon_session"))receivedCookie=pair[1];}
                    if(System.currentTimeMillis()>=expires||cookie==null||!serviceLifecycle&&!equal(cookie,receivedCookie)){respond(out,401,"application/json",jsonError("unauthorized_local_session"),null);return;}
                    if(!Arrays.asList("GET","POST").contains(method)){respond(out,405,"application/json",jsonError("METHOD_NOT_ALLOWED"),null);return;}
                    if(method.equals("POST")&&!equal(csrf,headers.get("x-csrf-token"))){respond(out,403,"application/json",jsonError("invalid_csrf_token"),null);return;}
                    if(method.equals("POST")&&path.equals("/api/attachments/encrypt-stream")){
                        if(!"application/octet-stream".equals(headers.get("content-type"))||!headers.containsKey("content-length")){
                            respond(out,415,"application/json",jsonError("BINARY_REQUIRED"),null);return;
                        }
                        String mime=headers.getOrDefault("x-pigeon-attachment-type","application/octet-stream");
                        if(!mime.matches("[A-Za-z0-9!#$&^_.+-]{1,63}/[A-Za-z0-9!#$&^_.+-]{1,63}"))mime="application/octet-stream";
                        String filename=URLDecoder.decode(headers.getOrDefault("x-pigeon-filename","attachment.bin"),"UTF-8");
                        JSONObject manifest=engine.uploadAttachment(input,length,filename,mime);
                        respond(out,200,"application/json",Crypto.utf8(manifest.toString()),null);return;
                    }
                    if(method.equals("POST")&&path.equals("/api/attachments/encrypt")&&length>1400000){
                        respond(out,413,"application/json",jsonError("BINARY_REQUIRED"),null);return;
                    }
                    if(method.equals("POST")&&length>0&&!headers.getOrDefault("content-type","").startsWith("application/json")){respond(out,415,"application/json",jsonError("JSON_REQUIRED"),null);return;}
                    if(path.equals("/api/session")){respond(out,200,"application/json",Crypto.utf8(new JSONObject().put("csrfToken",csrf).put("vaultState",engine.state()).toString()),null);return;}
                    if(method.equals("GET")&&path.matches("/api/vault/files/(shard7|storage)")){
                        byte[] bytes=engine.exportFile(path.endsWith("shard7")?"shard7":"storage",engine.fileEpoch());
                        try{respond(out,200,"application/octet-stream",bytes,null);}finally{Crypto.wipe(bytes);}return;
                    }
                    if(method.equals("GET")&&path.matches("/api/attachments/[a-f0-9]{32}/decrypt")&&(query.containsKey("download")||query.containsKey("play")||query.containsKey("preview"))){
                        String id=path.split("/")[3],filename=engine.attachmentName(id);
                        boolean play="1".equals(query.get("play"))&&filename.matches("voice-note\\.(webm|ogg|m4a)");
                        String preview="1".equals(query.get("preview"))?imageType(filename):null;
                        String mime=preview!=null?preview:filename.endsWith(".m4a")?"audio/mp4":filename.endsWith(".ogg")?"audio/ogg":"audio/webm";
                        String extra=play||preview!=null?null:"Content-Disposition: attachment; filename=\""+filename.replaceAll("[^a-zA-Z0-9._ -]","_")
                            +"\"; filename*=UTF-8''"+URLEncoder.encode(filename,"UTF-8").replace("+","%20")+"\r\n";
                        boolean[] published={false};
                        try{
                            engine.streamAttachment(id,bodyLength->{
                                published[0]=true;
                                respondHeader(out,200,play||preview!=null?mime:"application/octet-stream",bodyLength,extra);
                                return out;
                            });
                            out.flush();
                        }catch(Exception failure){if(!published[0])throw failure;}
                        return;
                    }
                    if(method.equals("GET")&&!Arrays.asList("/api/vault/storage","/api/profile","/api/relay/config","/api/transport/status","/api/transport/privacy","/api/vault/status","/api/vault/horcrux-status","/api/access/state","/api/contacts","/api/contacts/invite","/api/power/status","/api/conversations/requests").contains(path)&&!path.matches("/api/messages/[a-f0-9-]{36}")&&!path.matches("/api/attachments/[a-f0-9]{32}/decrypt")){respond(out,405,"application/json",jsonError("METHOD_NOT_ALLOWED"),null);return;}
                    boolean credentials=method.equals("POST")&&path.matches("/api/vault/(create|open|restore|change-password)");
                    if(credentials&&length>128*1024){respond(out,413,"application/json",jsonError("BODY_TOO_LARGE"),null);return;}
                    Object result;
                    JSONObject body=readJson(input,length,credentials);
                    try{result=engine.handle(method,path,body,query);}
                    finally{
                        if(body instanceof VaultRequest)((VaultRequest)body).close();
                        if(serviceLifecycle)PigeonForegroundService.update(context,engine.deliveryEnabled());
                    }
                    if(path.equals("/api/vault/lock")){bootstrap=random();cookie=null;csrf=null;((JSONObject)result).put("bootstrapSecret",bootstrap);}
                    respond(out,200,"application/json",Crypto.utf8(result.toString()),null);
                }catch(NativeEngine.ApiError error){respond(out,error.status,"application/json",jsonError(error.getMessage()),null);}
                catch(Exception error){String code=error.getMessage();if(code==null||!code.matches("[A-Za-z0-9_ .:/-]{1,100}"))code="LOCAL_OPERATION_FAILED";respond(out,400,"application/json",jsonError(code),null);}
            }
        }catch(Exception ignored){/* Never log request bodies, identifiers, credentials, or decrypted content. */}
    }
    private static String imageType(String name){
        String lower=name.toLowerCase(Locale.ROOT);
        if(lower.endsWith(".png"))return "image/png";
        if(lower.endsWith(".jpg")||lower.endsWith(".jpeg"))return "image/jpeg";
        if(lower.endsWith(".webp"))return "image/webp";
        if(lower.endsWith(".gif"))return "image/gif";
        return null;
    }
    private static JSONObject readJson(InputStream input,int length) throws Exception {
        return readJson(input,length,false);
    }
    private static JSONObject readJson(InputStream input,int length,boolean credentials) throws Exception {
        if(length==0)return null;
        byte[] encoded=new byte[length];
        try{
            int offset=0;
            while(offset<length){
                int read=input.read(encoded,offset,length-offset);
                if(read<0)throw new EOFException();
                offset+=read;
            }
            return credentials?VaultRequest.parse(encoded):new JSONObject(new String(encoded,StandardCharsets.UTF_8));
        }finally{Crypto.wipe(encoded);}
    }
    private static byte[] jsonError(String code){try{return Crypto.utf8(new JSONObject().put("error",code).toString());}catch(Exception impossible){return Crypto.utf8("{\"error\":\"LOCAL_OPERATION_FAILED\"}");}}
    private void respond(OutputStream out,int status,String mime,byte[] bytes,String extra) throws IOException {
        respondHeader(out,status,mime,bytes.length,extra);out.write(bytes);out.flush();
    }
    private void respondHeader(OutputStream out,int status,String mime,long length,String extra) throws IOException {
        String cors=serviceLifecycle?"Access-Control-Allow-Origin: "+UI_ORIGIN+"\r\nVary: Origin\r\n":"";
        String header="HTTP/1.1 "+status+" "+(status==200?"OK":"Error")+"\r\nContent-Type: "+mime+"\r\nContent-Length: "+length+"\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: "+CSP+"\r\n"+cors+"Connection: close\r\n"+(extra==null?"":extra)+"\r\n";
        out.write(header.getBytes(StandardCharsets.US_ASCII));
    }
    @Override public void close(){closed=true;try{server.close();}catch(IOException ignored){}clients.shutdownNow();engine.close();}
    void foreground(boolean value){engine.foreground(value);}
    void wakeup(){engine.wakeup();}
    boolean deliveryEnabled(){return engine.deliveryEnabled();}
    void deliveryStopped(){engine.deliveryStopped();}
    void deliveryTimedOut(){engine.deliveryTimedOut();}
    void dozeExited(){engine.dozeExited();}
}
