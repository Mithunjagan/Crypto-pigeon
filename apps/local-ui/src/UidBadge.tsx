import { androidWebView } from "./motion/primitives";
import { useState, useEffect } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { Copy, Check, QrCode } from "lucide-react";
import QRCode from "qrcode";
import { Brand, spring } from "./ui";
import { TactileButton } from "./motion/primitives";

export function UidBadge({
  uid,
  api,
}: {
  uid: string;
  api:(path:string,options?:RequestInit)=>Promise<Response>;
}) {
  const [invite,setInvite]=useState(""),[progress,setProgress]=useState(0);
  useEffect(()=>{let live=true;setInvite("");if(!uid)return;const load=async()=>{try{const [invitation,transport]=await Promise.all([api('/api/contacts/invite'),api('/api/transport/status')]);if(!live)return;if(invitation.ok){const value=await invitation.json();if(live)setInvite(value.uri);}if(transport.ok){const value=await transport.json();if(live)setProgress(value.bootstrapPercent??0);}}catch{/* Retry while Tor connects. */}};void load();const timer=setInterval(()=>void load(),5000);return()=>{live=false;clearInterval(timer);};},[uid]);
  const [qr, setQr] = useState("");
  const [copied, setCopied] = useState<"invite" | "uid" | null>(null),
    [error, setError] = useState("");
  useEffect(() => {
    let live = true;
    setQr("");
    if (invite)
      void QRCode.toDataURL(invite, {
        width: 1024,
        margin: 4,
        errorCorrectionLevel: "L",
        color: { dark: "#0b1020", light: "#ffffff" },
      })
        .then((value) => {
          if (live) setQr(value);
        })
        .catch(() => {
          if (live) setError("QR code unavailable. Copy your signed invite instead.");
        });
    return () => {
      live = false;
    };
  }, [invite]);
  useEffect(() => {
    if (copied) {
      const t = setTimeout(() => setCopied(null), 2500);
      return () => clearTimeout(t);
    }
  }, [copied]);
  return (
    <div className="identity-content">
      <motion.section
        className="identity-card"
        initial={androidWebView ? { opacity: 0 } : { rotateX: 8, y: 8, opacity: 0 }}
        animate={androidWebView ? { opacity: 1 } : { rotateX: 0, y: 0, opacity: 1 }}
        transition={spring}
      >
        <div className="identity-top">
          <Brand compact />
          <span className="kicker">Public UID</span>
          <span className={`relay-label ${invite?'online':'checking'}`}>
            <i />
            {invite?"Tor ready":`Tor connecting ${progress}%`}
          </span>
        </div>
        <div className="identity-value">
          {uid ? <TactileButton type="button" className="uid-copy" aria-label="Copy public UID" onClick={async()=>{
            try {
              await navigator.clipboard.writeText(uid);
              setCopied("uid");
              setError("");
            } catch {
              setError("Could not copy the public UID.");
            }
          }}><code>{uid}</code></TactileButton> : <code>Not registered yet</code>}
          <motion.button
            type="button"
            whileTap={{ scale: 0.9 }}
            className="icon-button"
            disabled={!invite}
            aria-label="Copy signed contact invite"
            onClick={async () => {
              try {
                await navigator.clipboard.writeText(invite);
                navigator.vibrate?.(8);
                setCopied("invite");
                setError("");
              } catch {
                setError("Copy unavailable. Select and copy your signed invite below.");
              }
            }}
          >
            <AnimatePresence mode="wait" initial={false}>
              <motion.span
                key={copied==="invite" ? "copied" : "copy"}
                initial={{ opacity: 0, rotate: -40, scale: 0.5 }}
                animate={{ opacity: 1, rotate: 0, scale: 1 }}
                exit={{ opacity: 0, scale: 0.5 }}
                transition={spring}
              >
                {copied==="invite" ? <Check size={18} /> : <Copy size={18} />}
              </motion.span>
            </AnimatePresence>
          </motion.button>
        </div>
        <p className="identity-footer">
          Exchange signed invites with someone you know. Both people import each other's invite.
        </p>
      </motion.section>
      <div className="qr-card">
        {qr ? (
          <img src={qr} width={512} height={512} style={{maxWidth:'100%',height:'auto'}} alt={`Signed contact invite QR for ${uid}`} />
        ) : (
          <QrCode size={80} strokeWidth={0.7} />
        )}
        <span className="qr-caption">Let someone scan this to connect</span>
      </div>
      {invite&&<div className="route-options">
        <button type="button" className="btn-secondary" onClick={async()=>{
          try{await navigator.clipboard.writeText(invite);setCopied("invite");setError("");}
          catch{setError("Copy unavailable. Select the link below to copy it.");}
        }}>Copy link</button>
        {typeof (window as any).CryptoPigeonFiles?.shareInvite==="function"&&
          <button type="button" className="btn-primary" onClick={()=>{(window as any).CryptoPigeonFiles.shareInvite(invite,qr);}}>Share invite</button>}
      </div>}
      {invite&&<details><summary>Signed invite link</summary><textarea readOnly aria-label="Signed invite link" value={invite} style={{width:'100%',minHeight:100}}/></details>}
      <AnimatePresence initial={false} mode="wait">
        <motion.p className="field-help" role="status" key={copied??error}
          initial={{ opacity: 0, y: 4 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -4 }}>
          {copied==="invite" ? "Signed contact invite copied."
            : copied==="uid" ? "Public UID copied."
            : error || "Keep your Vault ID and passphrase private."}
        </motion.p>
      </AnimatePresence>
    </div>
  );
}
