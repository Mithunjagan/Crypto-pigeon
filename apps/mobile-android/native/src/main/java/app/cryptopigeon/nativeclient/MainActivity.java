package app.cryptopigeon.nativeclient;

import android.Manifest;
import androidx.activity.ComponentActivity;
import androidx.activity.OnBackPressedCallback;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.*;
import android.graphics.Color;
import android.webkit.*;
import android.view.WindowManager;
import android.widget.*;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowCompat;
import androidx.core.view.WindowInsetsCompat;
import java.io.*;
import java.net.HttpURLConnection;
import androidx.webkit.WebViewAssetLoader;
import java.util.concurrent.Executors;

/** Standalone launcher: WebView and the native engine share this app's lifecycle. */
public final class MainActivity extends ComponentActivity {
    private WebView view;private LocalBridge bridge;private ValueCallback<Uri[]> fileSelection;private PermissionRequest microphone;
    private String exportUrl;
    private volatile String legacyStoragePage;
    private static final String STORAGE_MIGRATION_PAGE="/.pigeon-storage-migration";
    private static final String VAULT_STORAGE_KEYS="['cp-browser-shard-v1','cp-browser-shards-v2','cp-active-vault-v2','cp-decoy-shard-v1']";
    private String sovereignKind,sovereignRequest;private long sovereignEpoch;
    private boolean pickingStorage;private volatile String selectedStorageUri;
    private void fileResult(String request,boolean success,String error){runOnUiThread(()->{if(view!=null)view.evaluateJavascript("window.dispatchEvent(new CustomEvent('cp-file-saved',{detail:{id:"+org.json.JSONObject.quote(request)+",ok:"+success+",error:"+org.json.JSONObject.quote(error==null?"":error)+"}}))",null);});}
    private final java.util.concurrent.atomic.AtomicReference<String> pendingInvite=new java.util.concurrent.atomic.AtomicReference<>();
    private void receiveInvite(Intent incoming){
        if(!Intent.ACTION_VIEW.equals(incoming.getAction()))return;
        Uri uri=incoming.getData();
        incoming.setData(null);
        if(uri==null||!"pigeon".equals(uri.getScheme())||!"invite".equals(uri.getHost()))return;
        String value=uri.toString();
        pendingInvite.set(value.length()<=4096?value:"pigeon://invite");
        if(view!=null&&local(Uri.parse(view.getUrl()==null?"":view.getUrl())))
            view.evaluateJavascript("window.dispatchEvent(new Event('cp-invite-ready'))",null);
    }
    @Override protected void onNewIntent(Intent incoming){super.onNewIntent(incoming);receiveInvite(incoming);}
    private void shareInvite(String invite,String image){
        if(view==null||view.getUrl()==null||!local(Uri.parse(view.getUrl())))return;
        try{
            ServerlessInvite.parse(invite);
            Intent text=new Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT,invite);
            Intent share=text;
            if(image!=null&&image.startsWith("data:image/png;base64,")&&image.length()<1_000_000){
                byte[] png=Crypto.unb64(image.substring("data:image/png;base64,".length()));
                if(png.length<8||!java.util.Arrays.equals(java.util.Arrays.copyOf(png,8),new byte[]{(byte)137,80,78,71,13,10,26,10}))throw new IOException();
                File folder=new File(getCacheDir(),"invite-share");NativeIo.directory(folder);
                File[] old=folder.listFiles();if(old!=null)for(File item:old)if(item.lastModified()<System.currentTimeMillis()-3600000)item.delete();
                File file=new File(folder,"Crypto-Pigeon-"+java.util.UUID.randomUUID()+".png");
                NativeIo.atomic(file,png);
                Uri content=androidx.core.content.FileProvider.getUriForFile(this,getPackageName()+".invite-files",file);
                share=new Intent(Intent.ACTION_SEND).setType("image/png").putExtra(Intent.EXTRA_STREAM,content).putExtra(Intent.EXTRA_TEXT,invite)
                    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                share.setClipData(android.content.ClipData.newRawUri("Crypto Pigeon invite",content));
            }
            Intent chooser=Intent.createChooser(share,"Share Crypto Pigeon invite");
            if(share!=text)chooser.putExtra(Intent.EXTRA_INITIAL_INTENTS,new Intent[]{text});
            startActivity(chooser);
        }catch(Exception unavailable){Toast.makeText(this,"Could not share the invite. Try copying the link.",Toast.LENGTH_SHORT).show();}
    }
    public final class FileBridge {
        @JavascriptInterface public String apiOrigin(){return bridge.origin;}
        @JavascriptInterface public String apiToken(){return bridge.token;}
        @JavascriptInterface public String takeInvite(){return pendingInvite.getAndSet(null);}
        @JavascriptInterface public void shareInvite(String invite,String image){runOnUiThread(()->MainActivity.this.shareInvite(invite,image));}
        @JavascriptInterface public String storageSelection(){return selectedStorageUri;}
        @JavascriptInterface public void save(String kind,String request){runOnUiThread(()->{
            if(view==null||!local(Uri.parse(view.getUrl()))||!java.util.Arrays.asList("shard7","storage","diagnostics").contains(kind)||request==null||!request.matches("[a-zA-Z0-9-]{1,64}"))return;
            if(sovereignRequest!=null){fileResult(request,false,"FILE_PICKER_BUSY");return;}
            sovereignKind=kind;sovereignRequest=request;sovereignEpoch=bridge.fileEpoch();
            Intent save=new Intent(Intent.ACTION_CREATE_DOCUMENT).setType(kind.equals("diagnostics")?"application/json":"application/octet-stream").addCategory(Intent.CATEGORY_OPENABLE).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION|Intent.FLAG_GRANT_WRITE_URI_PERMISSION|Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION);
            save.putExtra(Intent.EXTRA_TITLE,kind.equals("shard7")?"segment-07.cp7":kind.equals("storage")?"pigeon.cpvault":"crypto-pigeon-diagnostics.json");
            try{startActivityForResult(save,4);}catch(Exception unavailable){sovereignRequest=null;fileResult(request,false,"FILE_PICKER_UNAVAILABLE");}
        });}
    }
    private android.content.BroadcastReceiver screenReceiver;
    private boolean backPending;
    private void navigateBack(){
        if(backPending||isFinishing()||isDestroyed())return;
        if(view==null||!local(Uri.parse(view.getUrl()==null?"":view.getUrl()))){moveTaskToBack(true);return;}
        WindowInsetsCompat insets=ViewCompat.getRootWindowInsets(view);
        if(insets!=null&&insets.isVisible(WindowInsetsCompat.Type.ime())){
            WindowCompat.getInsetsController(getWindow(),view).hide(WindowInsetsCompat.Type.ime());return;
        }
        backPending=true;
        view.evaluateJavascript("Boolean(window.CryptoPigeonNavigation && window.CryptoPigeonNavigation.back())",result->{
            backPending=false;if(isFinishing()||isDestroyed())return;
            // At the root, behave like Home. Keep the activity, draft and vault
            // service alive instead of destroying them on a navigation gesture.
            if(!"true".equals(result))moveTaskToBack(true);
        });
    }
    @Override protected void onResume(){super.onResume();if(bridge!=null)bridge.foreground(true);}
    @Override protected void onPause(){if(bridge!=null)bridge.foreground(false);super.onPause();}
    private boolean local(Uri uri){return "https".equals(uri.getScheme())&&WebViewAssetLoader.DEFAULT_DOMAIN.equals(uri.getHost())&&uri.getPort()==-1&&uri.getUserInfo()==null;}
    private boolean loopback(Uri uri){
        return bridge!=null&&"http".equals(uri.getScheme())&&"127.0.0.1".equals(uri.getHost())&&uri.getPort()==bridge.port&&uri.getUserInfo()==null;
    }
    private static WebResourceResponse forbidden(){
        return new WebResourceResponse("text/plain","UTF-8",403,"Forbidden",java.util.Collections.emptyMap(),new ByteArrayInputStream(new byte[0]));
    }
    private WebResourceResponse loadAsset(String path){
        String file=path.isEmpty()?"index.html":path;
        if(!file.equals("index.html")&&!file.matches("assets/[A-Za-z0-9_.-]+\\.((m?js)|css|png|svg|woff2?)"))return forbidden();
        String mime=file.endsWith(".js")||file.endsWith(".mjs")?"application/javascript":
            file.endsWith(".css")?"text/css":file.endsWith(".svg")?"image/svg+xml":
            file.endsWith(".png")?"image/png":file.endsWith(".woff2")?"font/woff2":
            file.endsWith(".woff")?"font/woff":"text/html";
        try{
            return new WebResourceResponse(mime,mime.startsWith("text/")||mime.equals("application/javascript")?"UTF-8":null,200,"OK",
                java.util.Map.of("Content-Security-Policy",LocalBridge.CSP+"; connect-src 'self' "+bridge.origin,
                    "Referrer-Policy","no-referrer","X-Content-Type-Options","nosniff","Cache-Control","no-store"),
                getAssets().open("ui/"+file));
        }catch(IOException missing){return forbidden();}
    }
    private WebResourceResponse localGet(WebResourceRequest request){
        Uri uri=request.getUrl();
        HttpURLConnection connection=null;
        try{
            String path=uri.getEncodedPath()+(uri.getEncodedQuery()==null?"":"?"+uri.getEncodedQuery());
            connection=bridge.openUiGet(path);
            int status=connection.getResponseCode();
            if(status>=300&&status<400)return forbidden();
            String mime=connection.getContentType();
            if(mime==null)mime="application/octet-stream";
            java.util.Map<String,String> headers=new java.util.HashMap<>();
            for(String name:java.util.List.of("Cache-Control","Content-Length","Content-Disposition","X-Content-Type-Options")){
                String value=connection.getHeaderField(name);if(value!=null)headers.put(name,value);
            }
            InputStream input=status<400?connection.getInputStream():connection.getErrorStream();
            if(input==null)input=new ByteArrayInputStream(new byte[0]);
            HttpURLConnection owner=connection;
            WebResourceResponse response=new WebResourceResponse(mime,mime.startsWith("text/")||mime.equals("application/json")?"UTF-8":null,
                status,status<400?"OK":"Error",headers,new FilterInputStream(input){
                    @Override public void close() throws IOException {try{super.close();}finally{owner.disconnect();}}
                });
            connection=null;
            return response;
        }catch(Exception unavailable){return forbidden();}
        finally{if(connection!=null)connection.disconnect();}
    }
    private void openUi(){
        legacyStoragePage=null;
        view.addJavascriptInterface(new FileBridge(),"CryptoPigeonFiles");
        view.loadUrl(bridge.entry());
    }
    private void startUi(){
        android.content.SharedPreferences settings=getSharedPreferences("bridge",0);
        int port=settings.getInt("port",0);
        if(port<1||port>65535||settings.getBoolean("assetOriginMigrated",false)){openUi();return;}
        legacyStoragePage="http://127.0.0.1:"+port+STORAGE_MIGRATION_PAGE;
        view.loadUrl(legacyStoragePage);
    }
    private void migrateStorage(String url){
        if(!url.equals(legacyStoragePage))return;
        view.evaluateJavascript("Object.fromEntries("+VAULT_STORAGE_KEYS+".map(k=>[k,localStorage.getItem(k)]))",values->{
            if(isDestroyed()||!url.equals(legacyStoragePage))return;
            legacyStoragePage=LocalBridge.UI_ORIGIN+STORAGE_MIGRATION_PAGE;
            String page=legacyStoragePage;
            view.setWebViewClient(new WebViewClient(){
                @Override public boolean shouldOverrideUrlLoading(WebView v,WebResourceRequest request){return true;}
                @Override public WebResourceResponse shouldInterceptRequest(WebView v,WebResourceRequest request){
                    return request.getUrl().toString().equals(page)?migrationPage():forbidden();
                }
                @Override public void onPageFinished(WebView v,String completed){
                    if(!page.equals(completed))return;
                    String data;
                    try{data=new org.json.JSONObject(values).toString();}catch(Exception invalid){data="{}";}
                    v.evaluateJavascript("(()=>{const data=JSON.parse("+org.json.JSONObject.quote(data)+");for(const k of "+VAULT_STORAGE_KEYS+
                        ")if(typeof data[k]==='string'&&localStorage.getItem(k)===null)localStorage.setItem(k,data[k]);return true})()",result->{
                        if(isDestroyed())return;
                        if("true".equals(result))getSharedPreferences("bridge",0).edit().putBoolean("assetOriginMigrated",true).apply();
                        installClient();
                        openUi();
                    });
                }
            });
            view.loadUrl(page);
        });
    }
    private static WebResourceResponse migrationPage(){
        return new WebResourceResponse("text/html","UTF-8",200,"OK",
            java.util.Map.of("Content-Security-Policy","default-src 'none'; object-src 'none'; frame-ancestors 'none'"),
            new ByteArrayInputStream(Crypto.utf8("<!doctype html><meta charset=utf-8>")));
    }
    private void installClient(){
        WebViewAssetLoader assets=new WebViewAssetLoader.Builder().addPathHandler("/",this::loadAsset).build();
        view.setWebViewClient(new WebViewClient(){
            @Override public boolean shouldOverrideUrlLoading(WebView v,WebResourceRequest request){
                Uri uri=request.getUrl();
                if(local(uri)&&request.isForMainFrame()&&isAttachmentDownload(uri)){prepareAttachmentSave(uri,null,null);return true;}
                return !local(uri)||!"/".equals(uri.getPath());
            }
            @Override public WebResourceResponse shouldInterceptRequest(WebView v,WebResourceRequest request){
                Uri uri=request.getUrl();String path=uri.getPath();
                if(uri.toString().equals(legacyStoragePage)&&request.isForMainFrame())return migrationPage();
                if(path==null)return forbidden();
                if(loopback(uri)&&!request.isForMainFrame()&&path.startsWith("/api/")&&
                    ("POST".equals(request.getMethod())||"OPTIONS".equals(request.getMethod())))return null;
                if(!local(uri)||!"GET".equals(request.getMethod()))return forbidden();
                if(path.startsWith("/api/"))return localGet(request);
                WebResourceResponse response=assets.shouldInterceptRequest(uri);
                return response==null?forbidden():response;
            }
            @Override public void onReceivedSslError(WebView v,SslErrorHandler handler,android.net.http.SslError error){handler.cancel();}
            @Override public void onPageFinished(WebView v,String url){
                migrateStorage(url);
            }
        });
    }
    private boolean isAttachmentDownload(Uri uri){
        return uri.getPath()!=null&&uri.getPath().matches("/api/attachments/[a-f0-9]{32}/decrypt")&&"1".equals(uri.getQueryParameter("download"));
    }
    private void prepareAttachmentSave(Uri uri,String disposition,String mime){
        if(exportUrl!=null)return;
        exportUrl=uri.getEncodedPath()+"?download=1";
        String guessed=URLUtil.guessFileName(uri.toString(),disposition,mime);
        if(disposition!=null){saveAttachment(guessed,disposition);return;}
        java.util.concurrent.ExecutorService worker=Executors.newSingleThreadExecutor();
        worker.execute(()->{
            String filename=guessed;
            try{filename=bridge.attachmentName(uri.getPathSegments().get(2));}catch(Exception unavailable){}
            String title=filename;
            runOnUiThread(()->{if(!isDestroyed()&&!isFinishing())saveAttachment(title,null);});
            worker.shutdown();
        });
    }
    private void saveAttachment(String filename,String disposition){
        Intent save=new Intent(Intent.ACTION_CREATE_DOCUMENT).setType("application/octet-stream").addCategory(Intent.CATEGORY_OPENABLE);
        if(disposition!=null){
            java.util.regex.Matcher match=java.util.regex.Pattern.compile("filename\\*=UTF-8''([^;]+)").matcher(disposition);
            if(match.find())filename=Uri.decode(match.group(1));
        }
        save.putExtra(Intent.EXTRA_TITLE,filename);
        try{startActivityForResult(save,3);}catch(Exception unavailable){exportUrl=null;}
    }
    @Override public void onCreate(Bundle state){
        super.onCreate(state);getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);
        getOnBackPressedDispatcher().addCallback(this,new OnBackPressedCallback(true){
            @Override public void handleOnBackPressed(){navigateBack();}
        });
        WindowCompat.setDecorFitsSystemWindows(getWindow(),false);
        getWindow().setStatusBarColor(Color.rgb(4,7,17));getWindow().setNavigationBarColor(Color.rgb(4,7,17));
        try{bridge=PigeonRuntime.bridge(this);}catch(Exception failure){TextView message=new TextView(this);message.setText("Crypto Pigeon could not open its local vault service. Close and reopen the app.");message.setTextColor(Color.WHITE);message.setPadding(32,64,32,32);message.setBackgroundColor(Color.rgb(4,7,17));setContentView(message);return;}
        if(Build.VERSION.SDK_INT>=33&&checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)!=PackageManager.PERMISSION_GRANTED&&!getPreferences(0).getBoolean("notificationsAsked",false)){getPreferences(0).edit().putBoolean("notificationsAsked",true).apply();requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS},5);}
        view=new WebView(this){
            // Android 14+ can ignore autofill importance. Do not publish HTML
            // credential fields to the password manager's virtual structure.
            @Override public void onProvideAutofillVirtualStructure(android.view.ViewStructure structure,int flags){}
        };view.setBackgroundColor(Color.rgb(4,7,17));view.getSettings().setJavaScriptEnabled(true);view.getSettings().setDomStorageEnabled(true);view.getSettings().setAllowFileAccess(false);view.getSettings().setAllowContentAccess(false);view.getSettings().setAllowFileAccessFromFileURLs(false);view.getSettings().setAllowUniversalAccessFromFileURLs(false);view.getSettings().setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);view.getSettings().setMediaPlaybackRequiresUserGesture(true);
        // Avoid password-generation popups interrupting manual vault entry.
        view.setImportantForAutofill(android.view.View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        CookieManager.getInstance().setAcceptThirdPartyCookies(view,false);WebView.setWebContentsDebuggingEnabled(BuildConfig.DEBUG);
        installClient();
        view.setWebChromeClient(new WebChromeClient(){
            @Override public boolean onShowFileChooser(WebView v,ValueCallback<Uri[]> callback,FileChooserParams params){if(fileSelection!=null)fileSelection.onReceiveValue(null);fileSelection=callback;pickingStorage=java.util.Arrays.asList(params.getAcceptTypes()).contains(".cpvault");Intent picker=new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION|Intent.FLAG_GRANT_WRITE_URI_PERMISSION|Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION);try{startActivityForResult(picker,2);}catch(Exception unavailable){fileSelection=null;callback.onReceiveValue(null);}return true;}
            @Override public void onPermissionRequest(PermissionRequest request){
                if(!local(request.getOrigin())){request.deny();return;}
                java.util.ArrayList<String> needed=new java.util.ArrayList<>();
                for(String resource:request.getResources()){
                    if(PermissionRequest.RESOURCE_AUDIO_CAPTURE.equals(resource))needed.add(Manifest.permission.RECORD_AUDIO);
                    else if(PermissionRequest.RESOURCE_VIDEO_CAPTURE.equals(resource))needed.add(Manifest.permission.CAMERA);
                    else{request.deny();return;}
                }
                boolean granted=true;for(String permission:needed)if(checkSelfPermission(permission)!=PackageManager.PERMISSION_GRANTED)granted=false;
                if(granted)request.grant(request.getResources());
                else{if(microphone!=null)microphone.deny();microphone=request;requestPermissions(needed.toArray(new String[0]),1);}
            }
            @Override public void onPermissionRequestCanceled(PermissionRequest request){if(microphone==request)microphone=null;}
        });
        view.setDownloadListener((url,agent,disposition,mime,length)->{
            Uri uri=Uri.parse(url);
            if(local(uri)&&isAttachmentDownload(uri))prepareAttachmentSave(uri,disposition,mime);
        });
        FrameLayout frame=new FrameLayout(this);frame.addView(view);setContentView(frame);
        ViewCompat.setOnApplyWindowInsetsListener(frame,(v,insets)->{
            androidx.core.graphics.Insets safe=insets.getInsets(
                WindowInsetsCompat.Type.systemBars()|WindowInsetsCompat.Type.displayCutout()|WindowInsetsCompat.Type.ime());
            if(v.getPaddingLeft()!=safe.left||v.getPaddingTop()!=safe.top||v.getPaddingRight()!=safe.right||v.getPaddingBottom()!=safe.bottom)
                v.setPadding(safe.left,safe.top,safe.right,safe.bottom);
            return WindowInsetsCompat.CONSUMED;
        });
        ViewCompat.requestApplyInsets(frame);
        receiveInvite(getIntent());
        startUi();
        screenReceiver=new android.content.BroadcastReceiver(){public void onReceive(android.content.Context c,Intent i){if(bridge!=null)bridge.foreground(!Intent.ACTION_SCREEN_OFF.equals(i.getAction())&&hasWindowFocus());}};
        android.content.IntentFilter screenFilter=new android.content.IntentFilter();screenFilter.addAction(Intent.ACTION_SCREEN_OFF);screenFilter.addAction(Intent.ACTION_SCREEN_ON);registerReceiver(screenReceiver,screenFilter,android.content.Context.RECEIVER_NOT_EXPORTED);
    }
    @Override public void onRequestPermissionsResult(int code,String[] permissions,int[] grants){super.onRequestPermissionsResult(code,permissions,grants);if(code==1&&microphone!=null){boolean allowed=grants.length>0;for(int grant:grants)allowed&=grant==PackageManager.PERMISSION_GRANTED;if(allowed)microphone.grant(microphone.getResources());else microphone.deny();microphone=null;}}
    @Override protected void onActivityResult(int code,int result,Intent data){
        super.onActivityResult(code,result,data);
        if(code==4&&sovereignRequest!=null){
            String request=sovereignRequest,kind=sovereignKind;long epoch=sovereignEpoch;sovereignRequest=null;sovereignKind=null;
            if(result!=RESULT_OK||data==null||data.getData()==null){fileResult(request,false,"SAVE_CANCELLED");return;}
            Uri destination=data.getData();if(!"content".equals(destination.getScheme())){fileResult(request,false,"INVALID_DOCUMENT_URI");return;}
            final int grants=data.getFlags()&(Intent.FLAG_GRANT_READ_URI_PERMISSION|Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
            java.util.concurrent.ExecutorService worker=Executors.newSingleThreadExecutor();worker.execute(()->{
                byte[] bytes=null;try{
                    bytes=bridge.exportFile(kind,epoch);
                    try(OutputStream output=getContentResolver().openOutputStream(destination,"wt")){if(output==null)throw new IOException("STORAGE_FILE_UNAVAILABLE");output.write(bytes);output.flush();}
                    if(kind.equals("storage")){getContentResolver().takePersistableUriPermission(destination,grants);}
                    bridge.fileSaved(kind,epoch,destination);fileResult(request,true,null);
                }catch(Exception failure){fileResult(request,false,"FILE_SAVE_FAILED");}finally{Crypto.wipe(bytes);worker.shutdown();}
            });return;
        }
        if(code==2&&fileSelection!=null){Uri selected=result==RESULT_OK&&data!=null?data.getData():null;if(selected!=null&&!"content".equals(selected.getScheme()))selected=null;if(pickingStorage){selectedStorageUri=null;if(selected!=null)try{int grants=data.getFlags()&(Intent.FLAG_GRANT_READ_URI_PERMISSION|Intent.FLAG_GRANT_WRITE_URI_PERMISSION);getContentResolver().takePersistableUriPermission(selected,grants);if((grants&Intent.FLAG_GRANT_WRITE_URI_PERMISSION)!=0)selectedStorageUri=selected.toString();}catch(Exception readOnly){/* Import remains available for read-only providers. */}}fileSelection.onReceiveValue(selected==null?null:new Uri[]{selected});fileSelection=null;pickingStorage=false;}
        if(code==3&&(result!=RESULT_OK||data==null)){exportUrl=null;return;}
        if(code==3&&exportUrl!=null){Uri destination=data.getData();String url=exportUrl;exportUrl=null;
            java.util.concurrent.ExecutorService worker=Executors.newSingleThreadExecutor();worker.execute(()->{HttpURLConnection connection=null;try{
                connection=bridge.openUiGet(url);
                if(connection.getResponseCode()!=200)throw new IOException("download_failed");
                try(InputStream input=connection.getInputStream();OutputStream output=getContentResolver().openOutputStream(destination,"w")){byte[] buffer=new byte[65536];try{int n;while((n=input.read(buffer))!=-1)output.write(buffer,0,n);}finally{Crypto.wipe(buffer);}}
                runOnUiThread(()->Toast.makeText(this,"Verified attachment saved",Toast.LENGTH_SHORT).show());
            }catch(Exception failed){runOnUiThread(()->Toast.makeText(this,"Could not save attachment. Unlock the vault and retry.",Toast.LENGTH_LONG).show());}finally{if(connection!=null)connection.disconnect();worker.shutdown();}});
        }
    }
    @Override protected void onDestroy(){if(screenReceiver!=null)unregisterReceiver(screenReceiver);if(fileSelection!=null)fileSelection.onReceiveValue(null);if(microphone!=null)microphone.deny();if(view!=null){view.stopLoading();view.destroy();}super.onDestroy();}
}
