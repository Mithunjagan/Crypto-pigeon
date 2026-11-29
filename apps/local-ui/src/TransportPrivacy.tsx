import {useEffect,useState} from "react";
import {EyeOff,Route,UserX,Info} from "lucide-react";
import { TactileButton } from "./motion/primitives";

const routes = [
  ["DIRECT_TOR_P2P","Direct Tor P2P"],
  ["HYBRID_TOR_RELAY","Tor + Relay"],
  ["RELAY_ONLY","Relay Only"],
] as const;

export function TransportPrivacy({api,open}:{api:(path:string,options?:RequestInit)=>Promise<Response>;open:boolean}){
  const [state,setState]=useState<{blindRouting:boolean;duressArmed:boolean;mode:string;serverless:boolean;bootstrapPercent:number;activeTransport:string;typingIndicators:boolean;readReceipts:boolean;bridges?:string}|null>(null),[duressId,setDuressId]=useState(""),[saving,setSaving]=useState(false),[error,setError]=useState("");
  const [changingRoute, setChangingRoute] = useState(false);
  const [routeError, setRouteError] = useState("");
  const [changingActivity,setChangingActivity]=useState(false);
  const [bridgeDraft,setBridgeDraft]=useState<string|null>(null),[bridgeSaving,setBridgeSaving]=useState(false);
  const [bridgeNotice,setBridgeNotice]=useState("");
  useEffect(()=>{if(open){setBridgeDraft(null);setBridgeNotice("");}},[open]);
  useEffect(()=>{if(!open)return;let cancelled=false;const load=()=>void api("/api/transport/privacy").then(r=>r.ok?r.json():null).then(value=>{if(!cancelled)setState(value);}).catch(()=>{});load();const timer=setInterval(load,5000);return()=>{cancelled=true;clearInterval(timer);};},[open]);
  if(!state)return null;
  const changeRoute = async (mode:string) => {
    if (mode===state.mode || changingRoute) return;
    setChangingRoute(true);
    setRouteError("");
    try {
      const response = await api("/api/transport/config",{method:"POST",body:JSON.stringify({mode})});
      if (!response.ok) throw new Error("Could not change delivery route");
      const value = await response.json();
      setState(current=>current?{...current,...value}:current);
    } catch (failure) {
      setRouteError(failure instanceof Error ? failure.message : "Could not change delivery route");
    } finally {
      setChangingRoute(false);
    }
  };
  const changeActivity=async(kind:"typing"|"read_receipt",enabled:boolean)=>{
    setChangingActivity(true);
    setRouteError("");
    try {
      const response=await api("/api/transport/privacy",{method:"POST",body:JSON.stringify({kind,enabled})});
      if(!response.ok)throw new Error();
      setState(await response.json());
    } catch {
      setRouteError("Could not save your activity sharing preference.");
    } finally {
      setChangingActivity(false);
    }
  };
  const rows:[typeof EyeOff,string,string,"on"|"partial"|"off"][]=[
    [EyeOff,"IP address hidden from contacts",state.mode!=="RELAY_ONLY"?"Peer connections use Tor onion services.":"Messages go through the configured relay.",state.serverless||state.mode==='RELAY_ONLY'?"on":"partial"],
    [Route,"Message delivery",state.mode==='DIRECT_TOR_P2P'?(state.serverless?"Direct Tor Onion P2P. No application relay or FCM.":`Tor bootstrap ${state.bootstrapPercent}%. Messages stay queued.`):state.mode==='HYBRID_TOR_RELAY'?"Tor preferred, with an optional relay fallback.":"Encrypted relay delivery.",state.serverless?"on":"partial"],
    [UserX,"Duress vault",state.duressArmed?"A separate decoy vault is configured.":"Not configured.",state.duressArmed?"on":"off"],
  ];
  return <section className="privacy-shield" aria-label="Privacy protections">
    <ul className="shield-rows">{rows.map(([Icon,title,detail,level])=><li key={title}><span className={`shield-icon ${level}`}><Icon size={17}/></span><span><strong>{title}</strong><small>{detail}</small></span><span className={`shield-level ${level}`}>{level==="on"?"Active":level==="partial"?"Partial":"Off"}</span></li>)}</ul>
    <div className="field-label">
      <span>Delivery route</span>
      <div className="route-options" role="group" aria-label="Delivery route">
        {routes.map(([mode,label])=>(
          <TactileButton key={mode} type="button" aria-pressed={state.mode===mode}
            disabled={changingRoute} onClick={()=>void changeRoute(mode)}>{label}</TactileButton>
        ))}
      </div>
    </div>
    <p className="shield-caveat"><Info size={14}/>{state.mode==='DIRECT_TOR_P2P'?"Both devices need Tor connectivity at the same time. Offline messages stay on the sender's device.":"A configured relay can hold encrypted messages for offline recipients and observe connection timing and routing metadata."}</p>
    <form className="settings-subsection stack" onSubmit={async e=>{
      e.preventDefault();setBridgeNotice("");setRouteError("");setBridgeSaving(true);
      try{
        const response=await api("/api/transport/bridges",{method:"POST",body:JSON.stringify({bridges:bridgeDraft??state.bridges??""})});
        const value=await response.json();
        if(!response.ok){setRouteError(value.error==="TOR_BRIDGE_TRANSPORT_UNAVAILABLE"?
          "The Lyrebird pluggable transport is unavailable on this installation.":"Check the bridge lines and try again.");return;}
        setState(current=>current?{...current,bridges:value.bridges}:current);
        setBridgeDraft(null);
        setBridgeNotice(value.bridges?"Bridges saved. Tor will reconnect when enabled.":"Bridges cleared.");
      }catch{setRouteError("Could not save Tor bridges.");}finally{setBridgeSaving(false);}
    }}>
      <label className="field-label">Tor bridges
        <textarea className="glass-input" rows={3} maxLength={8192} spellCheck={false} autoComplete="off"
          placeholder="obfs4, snowflake, or webtunnel bridge lines" value={bridgeDraft??state.bridges??""}
          onChange={e=>setBridgeDraft(e.currentTarget.value)}/>
      </label>
      <p className="field-help">Paste one full bridge line per row. Clear the field and save to turn bridges off.</p>
      <button type="submit" className="btn-secondary" disabled={bridgeSaving||bridgeDraft===null}>{bridgeSaving?"Saving…":"Save bridges"}</button>
      {bridgeNotice&&<p role="status" className="field-help">{bridgeNotice}</p>}
    </form>
    <fieldset className="settings-subsection" disabled={changingActivity}>
      <legend>Share activity with contacts</legend>
      <label><input type="checkbox" checked={state.typingIndicators} onChange={e=>void changeActivity("typing",e.target.checked)}/> Typing indicators</label>
      <label><input type="checkbox" checked={state.readReceipts} onChange={e=>void changeActivity("read_receipt",e.target.checked)}/> Read receipts</label>
    </fieldset>
    {routeError&&<p role="alert" className="inline-warning">{routeError}</p>}
    <details className="settings-subsection"><summary>Set up a duress vault <span className="tag">Experimental</span></summary>
      <p>Unlocking with this second ID opens an isolated decoy vault instead of your real one. It has not been fully verified on Android yet.</p>
      <form className="stack" onSubmit={async e=>{e.preventDefault();setSaving(true);setError("");try{const r=await api("/api/duress/config",{method:"POST",body:JSON.stringify({duressId})});const body=await r.json();if(!r.ok)throw Error(body.error||"Could not configure decoy");localStorage.setItem("cp-decoy-shard-v1",body.decoyClientShard);setDuressId("");setState({...state,duressArmed:true});}catch(e){setError(e instanceof Error?e.message:"Could not configure decoy");}finally{setSaving(false);}}}><label className="field-label">Decoy Vault ID<input aria-label="Duress Decoy Vault ID" type="password" className="glass-input" minLength={16} maxLength={256} required value={duressId} onChange={e=>setDuressId(e.target.value)} autoComplete="off"/></label><button className="btn-secondary" disabled={saving}>{saving?"Creating encrypted decoy…":"Create decoy vault"}</button></form>{error&&<p role="alert" className="inline-warning">{error}</p>}
    </details>
  </section>;
}
