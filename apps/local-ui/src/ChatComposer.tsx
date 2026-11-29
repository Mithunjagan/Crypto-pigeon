import { useLayoutEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { ArrowUp, Loader2 } from "lucide-react";
import { AnimatePresence, motion } from "framer-motion";
import { androidWebView, SPRING_SNAPPY } from "./motion/primitives";

export function ChatComposer({ actions, microphone, recording, uploading, sending, onTyping, onSend }: {
  actions: ReactNode;
  microphone: ReactNode;
  recording: boolean;
  uploading: boolean;
  sending: boolean;
  onTyping: () => void;
  onSend: (text: string) => Promise<boolean>;
}) {
  const [draft, setDraft] = useState("");
  const input = useRef<HTMLTextAreaElement>(null);
  const canSend = draft.trim() && !recording;

  useLayoutEffect(() => {
    if (androidWebView || !input.current) return;
    input.current.style.height = "auto";
    input.current.style.height = Math.min(input.current.scrollHeight, 140) + "px";
  }, [draft]);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (!canSend || sending || uploading) return;
    const text = draft;
    setDraft("");
    if (!await onSend(text)) setDraft(current => current || text);
  };
  const send = <motion.button
    key="send"
    type="submit"
    disabled={sending || uploading}
    aria-label="Send message"
    className="send-button"
    initial={androidWebView ? false : { opacity: 0, scale: 0.7 }}
    animate={{ opacity: 1, scale: 1 }}
    exit={androidWebView ? undefined : { opacity: 0, scale: 0.7 }}
    whileTap={{ scale: 0.94 }}
    transition={SPRING_SNAPPY}
  >
    {sending ? <Loader2 className="spin" size={18} /> : <ArrowUp size={20} strokeWidth={2.6} />}
  </motion.button>;

  return (
    <form onSubmit={submit} className="composer">
      {actions}
      <textarea
        ref={input}
        rows={1}
        aria-label="Message"
        placeholder={recording ? "Recording your voice…" : "Type a message…"}
        disabled={recording}
        value={draft}
        onKeyDown={event => {
          if (event.key === "Enter" && !event.shiftKey && !event.nativeEvent.isComposing) {
            event.preventDefault();
            event.currentTarget.form?.requestSubmit();
          }
        }}
        onChange={event => {
          const text = event.currentTarget.value;
          setDraft(text);
          if (text.trim()) onTyping();
        }}
      />
      {androidWebView ? (canSend ? send : microphone) : (
        <AnimatePresence mode="popLayout" initial={false}>
          {canSend ? send : microphone}
        </AnimatePresence>
      )}
    </form>
  );
}
