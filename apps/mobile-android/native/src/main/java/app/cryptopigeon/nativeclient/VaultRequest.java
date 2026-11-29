package app.cryptopigeon.nativeclient;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import org.json.JSONException;
import org.json.JSONObject;

/** Redact credential values before handing the rest of the request to JSONObject. */
final class VaultRequest extends JSONObject implements AutoCloseable {
    private static final Set<String> PASSWORDS=Set.of("password","oldPassword","newPassword");
    private final Map<String,char[]> secrets;

    private VaultRequest(String metadata,Map<String,char[]> secrets) throws JSONException {
        super(metadata);
        this.secrets=secrets;
    }

    static VaultRequest parse(byte[] encoded) throws Exception {
        CharBuffer decoded=StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(encoded));
        char[] chars=decoded.array();
        Map<String,char[]> secrets=new HashMap<>();
        boolean transferred=false;
        try{
            int depth=0,limit=decoded.limit();
            for(int index=0;index<limit;index++){
                char first=chars[index];
                if(first=='{'||first=='[')depth++;
                else if(first=='}'||first==']')depth--;
                else if(first=='"'){
                    int start=index;
                    index=endQuote(chars,start,limit);
                    if(depth!=1)continue;
                    int colon=skipWhitespace(chars,index+1,limit);
                    if(colon==limit||chars[colon]!=':')continue;
                    char[] key=unescape(chars,start+1,index);
                    String name;
                    try{name=new String(key);}finally{Arrays.fill(key,'\0');}
                    if(!PASSWORDS.contains(name))continue;
                    int value=skipWhitespace(chars,colon+1,limit);
                    if(value==limit||chars[value]!='"'||secrets.containsKey(name))
                        throw new JSONException("INVALID_VAULT_CREDENTIALS");
                    index=endQuote(chars,value,limit);
                    secrets.put(name,unescape(chars,value+1,index));
                    Arrays.fill(chars,value+1,index,' ');
                }else if(first=='\''||first=='/'||first=='#'||first=='='||
                    first==':'&&depth==1&&!quotedNameBefore(chars,index)){
                    throw new JSONException("INVALID_VAULT_CREDENTIALS");
                }
            }
            VaultRequest result=new VaultRequest(new String(chars,0,decoded.limit()),secrets);
            transferred=true;
            return result;
        }finally{
            Arrays.fill(chars,'\0');
            if(!transferred)wipe(secrets);
        }
    }

    static char[] take(JSONObject body,String name) throws JSONException {
        if(body instanceof VaultRequest){
            char[] secret=((VaultRequest)body).secrets.remove(name);
            if(secret==null)throw new JSONException("INVALID_VAULT_CREDENTIALS");
            return secret;
        }
        char[] secret=body.getString(name).toCharArray();
        body.remove(name);
        return secret;
    }

    private static int skipWhitespace(char[] input,int offset,int end){
        while(offset<end&&Character.isWhitespace(input[offset]))offset++;
        return offset;
    }

    private static boolean quotedNameBefore(char[] text,int colon){
        int index=colon-1;
        while(index>=0&&Character.isWhitespace(text[index]))index--;
        return index>=0&&text[index]=='"';
    }

    private static int endQuote(char[] text,int start,int limit) throws JSONException {
        for(int i=start+1;i<limit;i++){
            char c=text[i];
            if(c=='"')return i;
            if(c<0x20)break;
            if(c=='\\'){
                if(++i>=limit)break;
                c=text[i];
                if(c=='u'){
                    if(i+4>=limit)break;
                    for(int digit=0;digit<4;digit++)
                        if(Character.digit(text[++i],16)<0)throw new JSONException("INVALID_VAULT_CREDENTIALS");
                }else if("\"\\/bfnrt".indexOf(c)<0)break;
            }
        }
        throw new JSONException("INVALID_VAULT_CREDENTIALS");
    }

    private static char[] unescape(char[] text,int start,int end){
        char[] buffer=new char[end-start];
        int length=0;
        try{
            for(int i=start;i<end;i++){
                char value=text[i];
                if(value=='\\'){
                    value=text[++i];
                    switch(value){
                        case 'u':
                            value=0;
                            for(int digit=0;digit<4;digit++)value=(char)(value*16+Character.digit(text[++i],16));
                            break;
                        case 'b':value='\b';break;
                        case 'f':value='\f';break;
                        case 'n':value='\n';break;
                        case 'r':value='\r';break;
                        case 't':value='\t';break;
                        default:break;
                    }
                }
                buffer[length++]=value;
            }
            return Arrays.copyOf(buffer,length);
        }finally{Arrays.fill(buffer,'\0');}
    }

    private static void wipe(Map<String,char[]> secrets){
        secrets.values().forEach(secret->Arrays.fill(secret,'\0'));
        secrets.clear();
    }

    @Override public void close(){wipe(secrets);}
}
