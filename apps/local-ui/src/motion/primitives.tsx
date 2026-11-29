import { useEffect, useRef, useState, type PointerEvent, type ReactNode, type Ref } from "react";
import { animate, motion, useDragControls, useMotionValue, useReducedMotion, type HTMLMotionProps } from "framer-motion";

export const androidWebView = typeof window !== "undefined" && /Android/i.test(navigator.userAgent)
  && ("CryptoPigeonFiles" in window || /\bwv\b/i.test(navigator.userAgent));
export const quickTransition = { type: "tween" as const, duration: 0.11, ease: "easeOut" as const };
export const SPRING_SNAPPY = androidWebView ? quickTransition : { type: "spring" as const, stiffness: 460, damping: 34, mass: .8 };
export const SPRING_SHEET = androidWebView ? quickTransition : { type: "spring" as const, stiffness: 360, damping: 36, mass: .9 };
export const SPRING_GENTLE = androidWebView ? quickTransition : { type: "spring" as const, stiffness: 260, damping: 28 };

const IMMEDIATE = { duration: 0 };
const ROW_REVEAL = 144;
const COMPACT_DETENT = 72;

export function TactileButton(props: HTMLMotionProps<"button">) {
  return <motion.button whileTap={{ scale: .96 }} transition={SPRING_SNAPPY} {...props} />;
}

type SheetProps = {
  mobile: boolean;
  title: string;
  panelRef: Ref<HTMLElement>;
  onClose: () => void;
  children: (grab: (event: PointerEvent<Element>) => void) => ReactNode;
};

export function DraggableSheet({ mobile, title, panelRef, onClose, children }: SheetProps) {
  const controls = useDragControls();
  const reduced = useReducedMotion();
  const y = useMotionValue(mobile && !reduced ? 180 : 0);
  const [compact, setCompact] = useState(false);
  useEffect(() => {
    const animation = animate(y, 0, reduced ? IMMEDIATE : SPRING_SHEET);
    return () => animation.stop();
  }, [reduced, y]);

  const grab = (event: PointerEvent<Element>) => {
    if (mobile && event.button === 0 && !(event.target as Element).closest("button")) {
      controls.start(event);
    }
  };

  return (
    <motion.section
      ref={panelRef}
      tabIndex={-1}
      role="dialog"
      aria-modal="true"
      aria-label={title}
      className={`glass-sheet ${compact ? "sheet-compact" : ""}`}
      style={{ y }}
      initial={reduced ? false : { opacity: 0 }}
      animate={{ opacity: 1 }}
      exit={{ opacity: 0, y: reduced || !mobile ? 0 : 120 }}
      transition={reduced ? IMMEDIATE : SPRING_SHEET}
      drag={mobile ? "y" : false}
      dragListener={false}
      dragControls={controls}
      dragConstraints={{ top: 0, bottom: COMPACT_DETENT }}
      dragElastic={{ top: .08, bottom: .45 }}
      dragMomentum={false}
      onDragEnd={(_, info) => {
        if (info.velocity.y > 650 || info.offset.y > (compact ? 54 : 128)) {
          onClose();
          return;
        }
        const next = info.offset.y >= 30 || (compact && info.offset.y > -30);
        setCompact(next);
        animate(y, next ? COMPACT_DETENT : 0, reduced ? IMMEDIATE : SPRING_SHEET);
      }}
      onClick={(event) => event.stopPropagation()}
    >
      {children(grab)}
    </motion.section>
  );
}

export function SwipeableRow({ open, setOpen, actions, children }: {
  open: boolean;
  setOpen: (open: boolean) => void;
  actions: ReactNode;
  children: ReactNode;
}) {
  const x = useMotionValue(0);
  const reduced = useReducedMotion();
  const consumed = useRef(false);
  const clearClick = useRef<number | undefined>(undefined);
  useEffect(() => {
    const animation = animate(x, open ? -ROW_REVEAL : 0, reduced ? IMMEDIATE : SPRING_SNAPPY);
    return () => animation.stop();
  }, [open, reduced, x]);
  useEffect(() => () => window.clearTimeout(clearClick.current), []);
  return (
    <div className="swipe-row">
      <div className="row-actions" inert={!open} aria-hidden={!open}>{actions}</div>
      <motion.div
        className="swipe-row-content"
        style={{ x }}
        drag="x"
        dragConstraints={{ left: -ROW_REVEAL, right: 0 }}
        dragElastic={.14}
        dragMomentum={false}
        onDragStart={() => { consumed.current = true; window.clearTimeout(clearClick.current); }}
        onDragEnd={(_, { offset, velocity }) => {
          const next = open ? offset.x < 38 && velocity.x < 380 : offset.x < -44 || velocity.x < -380;
          setOpen(next);
          animate(x, next ? -ROW_REVEAL : 0, reduced ? IMMEDIATE : SPRING_SNAPPY);
          clearClick.current = window.setTimeout(() => { consumed.current = false; }, 180);
        }}
        onClickCapture={(event) => {
          if (consumed.current) {
            event.preventDefault();
            event.stopPropagation();
          }
        }}
      >
        {children}
      </motion.div>
    </div>
  );
}

export function SwipeableMessage({ children, detail, sent, ...props }: HTMLMotionProps<"article"> & {
  detail: string;
  sent: boolean;
}) {
  const x = useMotionValue(0);
  const reduced = useReducedMotion();
  const [inspecting, setInspecting] = useState(false);
  return (
    <div className={`message-gesture ${sent ? "sent-gesture" : ""}`}>
      <span className={`message-gesture-detail ${inspecting ? "visible" : ""}`} aria-hidden="true">{detail}</span>
      <motion.article
        {...props}
        style={{ ...props.style, x }}
        drag="x"
        dragConstraints={{ left: sent ? -104 : 0, right: sent ? 0 : 104 }}
        dragElastic={.2}
        dragMomentum={false}
        onDragStart={() => setInspecting(true)}
        onDragEnd={() => {
          setInspecting(false);
          animate(x, 0, reduced ? IMMEDIATE : SPRING_SNAPPY);
        }}
      >
        {children}
      </motion.article>
    </div>
  );
}

export type CosmicMood = "idle" | "connecting" | "connected" | "warning" | "locked";

export function CosmicHorizon({ mood = "idle", dome = false }: { mood?: CosmicMood; dome?: boolean }) {
  const reduced = useReducedMotion();
  return (
    <div className={`cosmic-horizon ${dome ? "cosmic-dome" : ""}`} aria-hidden="true">
      <div className="cosmic-stars" />
      {(["idle", "connecting", "connected", "warning", "locked"] as const).map((tone) => (
        <motion.div key={tone} className={`cosmic-aura aura-${tone}`}
          initial={false} animate={{ opacity: mood === tone ? 1 : 0, scale: mood === tone ? 1 : .96 }}
          transition={reduced ? IMMEDIATE : SPRING_GENTLE} />
      ))}
    </div>
  );
}
