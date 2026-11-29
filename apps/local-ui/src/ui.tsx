import { useEffect, useRef, useState, type ReactNode } from "react";
import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import {useBackAction} from './useBackNavigation';
import { androidWebView, quickTransition, DraggableSheet, SPRING_SNAPPY, TactileButton } from "./motion/primitives";
import { X, Shield, Pause, Play } from "lucide-react";
import pigeonLogo from "./assets/pigeon-logo.png";

export const spring = SPRING_SNAPPY;
export const pageTransition=androidWebView?quickTransition:{type:'tween' as const,duration:0.22,ease:[0.22,1,0.36,1] as [number,number,number,number]};
export const fadeTransition=androidWebView?quickTransition:{type:'tween' as const,duration:0.16};

export function Brand({ compact = false, onClick }: { compact?: boolean; onClick?:()=>void }) {
  const marks = (
    <>
      <span className="brand-symbol" aria-hidden="true">
        <img src={pigeonLogo} alt="" draggable={false} />
      </span>
      {!compact && (
        <span>
          pigeon<span className="brand-period">.</span>
        </span>
      )}
    </>
  );
  return onClick
    ? <TactileButton type="button" className="brand brand-trigger" aria-label="Crypto Pigeon emblem" onClick={onClick}>{marks}</TactileButton>
    : <div className="brand">{marks}</div>;
}

export function Avatar({
  name,
  large = false,
}: {
  name: string;
  large?: boolean;
}) {
  return (
    <span aria-hidden="true" className={`avatar ${large ? "large" : ""}`}>
      {(name || "?")
        .split(/[\s._-]+/)
        .slice(0, 2)
        .map((n) => n[0])
        .join("")
        .toUpperCase()}
    </span>
  );
}

export function Sheet({
  open,
  onClose,
  title,
  eyebrow,
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  eyebrow?: string;
  children: ReactNode;
}) {
  const panel = useRef<HTMLElement>(null);
  const back=useBackAction(open,onClose,100),reducedMotion=useReducedMotion();
  const [mobile,setMobile]=useState(()=>window.matchMedia('(max-width: 767px)').matches);
  useEffect(()=>{const media=window.matchMedia('(max-width: 767px)'),changed=()=>setMobile(media.matches);media.addEventListener('change',changed);return()=>media.removeEventListener('change',changed);},[]);
  useEffect(() => {
    if (!open) return;
    const before = document.activeElement as HTMLElement | null;
    const frame = requestAnimationFrame(() => {if(back.isTop())panel.current?.focus();});
    const key = (e: KeyboardEvent) => {
      if(!back.isTop()&&!panel.current?.contains(document.activeElement))return;
      if (e.key === "Tab") {
        const nodes = Array.from(
          panel.current?.querySelectorAll<HTMLElement>(
            'button:not(:disabled), input:not(:disabled), a[href], textarea:not(:disabled), [tabindex="0"]',
          ) || [],
        ).filter((n) => n.getClientRects().length);
        const first = nodes[0],
          last = nodes[nodes.length - 1];
        if (!first) {
          e.preventDefault();
          return;
        }
        if (
          e.shiftKey &&
          (document.activeElement === first ||
            document.activeElement === panel.current)
        ) {
          e.preventDefault();
          last.focus();
        } else if (
          !e.shiftKey &&
          (document.activeElement === last ||
            document.activeElement === panel.current)
        ) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    document.addEventListener("keydown", key);
    return () => {
      cancelAnimationFrame(frame);
      document.removeEventListener("keydown", key);
      before?.focus();
    };
  }, [open]);
  return (
    <AnimatePresence>
      {open && (
        <motion.div
          className="sheet-backdrop"
          style={{zIndex:100+back.layer*2}}
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={reducedMotion?{duration:0}:fadeTransition}
          onClick={onClose}
        >
          <DraggableSheet mobile={mobile} title={title} panelRef={panel} onClose={onClose}>
            {(grab) => <>
            <div className="sheet-grab" onPointerDown={grab}><div className="sheet-grip" /></div>
            <header className="sheet-header" onPointerDown={grab}>
              <div>
                {eyebrow && <span className="kicker">{eyebrow}</span>}
                <h2>{title}</h2>
              </div>
              <button
                type="button"
                className="icon-button"
                aria-label={`Close ${title}`}
                onClick={onClose}
              >
                <X size={19} />
              </button>
            </header>
            <div className="sheet-content">{children}</div>
            </>}
          </DraggableSheet>
        </motion.div>
      )}
    </AnimatePresence>
  );
}

export function Waveform({ active = false }: { active?: boolean }) {
  return (
    <span className={`waveform ${active ? "playing" : ""}`} aria-hidden="true">
      {Array.from({ length: 26 }, (_, i) => (
        <i
          key={i}
          style={{
            height: `${6 + ((i * 17 + 11) % 25)}px`,
            animationDelay: `${i * -0.07}s`,
          }}
        />
      ))}
    </span>
  );
}

export function VoiceNote({ src }: { src: string }) {
  const audio = useRef<HTMLAudioElement>(null);
  const [state, setState] = useState({
    playing: false,
    duration: 0,
    elapsed: 0,
    error: false,
  });
  const format = (s: number) =>
    Number.isFinite(s)
      ? `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, "0")}`
      : "0:00";
  return (
    <div className="voice-note">
      <audio
        ref={audio}
        src={src}
        preload="metadata"
        onLoadedMetadata={() =>
          setState((s) => ({ ...s, duration: audio.current?.duration || 0 }))
        }
        onTimeUpdate={() =>
          setState((s) => ({ ...s, elapsed: audio.current?.currentTime || 0 }))
        }
        onPlay={() => setState((s) => ({ ...s, playing: true, error: false }))}
        onPause={() => setState((s) => ({ ...s, playing: false }))}
        onEnded={() => setState((s) => ({ ...s, playing: false }))}
        onError={() => setState((s) => ({ ...s, playing: false, error: true }))}
      />
      <button
        type="button"
        aria-label={state.playing ? "Pause voice note" : "Play voice note"}
        className="voice-play"
        onClick={async () => {
          if (!audio.current) return;
          if (state.playing) audio.current.pause();
          else
            try {
              await audio.current.play();
            } catch {
              setState((s) => ({ ...s, error: true }));
            }
        }}
      >
        {state.playing ? <Pause size={16} /> : <Play size={16} />}
      </button>
      <div className="voice-track">
        <Waveform active={state.playing} />
        <input
          aria-label="Voice note progress"
          type="range"
          min={0}
          max={Number.isFinite(state.duration) ? state.duration : 0}
          step="0.1"
          value={state.elapsed}
          onChange={(e) => {
            if (audio.current)
              audio.current.currentTime = Number(e.target.value);
          }}
        />
      </div>
      <span className="mono">
        {state.error
          ? "Retry"
          : format(state.playing ? state.elapsed : state.duration)}
      </span>
    </div>
  );
}

export function PrivacyNote() {
  return (
    <p className="privacy-note">
      <Shield size={14} /> End-to-end encrypted. Only you and your contacts can
      read your messages.
    </p>
  );
}
