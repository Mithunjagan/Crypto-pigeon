import { memo, useEffect, useRef, useState } from "react";
import { useReducedMotion } from "framer-motion";
import {
  LockKeyhole,
  FileCheck2,
  Download,
  Check,
  CheckCheck,
  Clock3,
  Loader2,
} from "lucide-react";
import { VoiceNote } from "./ui";
import { androidWebView, SPRING_GENTLE, SwipeableMessage } from "./motion/primitives";
const fields = [
  "message_id",
  "direction",
  "plaintext",
  "sent_at",
  "received_at",
  "status",
  "attachment_id",
  "attachment_ready",
  "file_size",
];
// What each state actually means, shown as a tooltip and read by screen readers.
const statuses: Record<string, [string, string]> = {
  sending: ["Sending…", "Saving the message on this device"],
  send_failed: ["Send unconfirmed", "Retry with the same message ID"],
  queued: ["Queued", "Saved on this device; retries while your vault is unlocked"],
  sent: ["Sent", "Accepted by the recipient device or configured relay"],
  delivered: ["Delivered", "Their device confirmed receipt"],
  read: ["Read", "They opened the message"],
};
function StatusIcon({ status }: { status: string }) {
  if (status === "sending") return <Loader2 size={12} className="spin" />;
  if (status === "queued" || status === "send_failed") return <Clock3 size={12} />;
  if (status === "sent") return <Check size={13} />;
  return <CheckCheck size={13} />;
}
const imageTypes: Record<string, string> = {
  png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", webp: "image/webp", gif: "image/gif",
};
const imagePreviewLimit = 6 * 1024 * 1024;

function AttachmentImage({ id, filename }: { id: string; filename: string }) {
  const container = useRef<HTMLDivElement>(null);
  const [src, setSrc] = useState("");
  const mime = imageTypes[filename.split(".").at(-1)?.toLowerCase() ?? ""];
  useEffect(() => {
    if (!mime || !container.current || typeof IntersectionObserver === "undefined") return;
    const controller = new AbortController();
    const observer = new IntersectionObserver(entries => {
      if (!entries.some(entry => entry.isIntersecting)) return;
      observer.disconnect();
      if ((window as Window & { CryptoPigeonFiles?: unknown }).CryptoPigeonFiles) {
        setSrc("/api/attachments/" + id + "/decrypt?preview=1");
        return;
      }
      void fetch(`/api/attachments/${id}/decrypt`, { signal: controller.signal })
        .then(response => response.ok ? response.json() : null)
        .then(data => {
          if (controller.signal.aborted || typeof data?.filedataB64 !== "string") return;
          if (data.filedataB64.length <= Math.ceil(imagePreviewLimit / 3) * 4) {
            setSrc(`data:${mime};base64,${data.filedataB64}`);
          }
        })
        .catch(() => { /* The download control remains available. */ });
    });
    observer.observe(container.current);
    return () => { observer.disconnect(); controller.abort(); };
  }, [id, mime]);
  return <div ref={container} className="attachment-preview-slot">{src && <img className="attachment-preview" src={src} alt={filename} loading="lazy" onError={()=>setSrc("")}/>}</div>;
}

export const MessageBubble = memo(
  function MessageBubble({ msg, enter=false, onRetry }: { msg: any; enter?: boolean; onRetry?: (message: any) => void }) {
    const reducedMotion=useReducedMotion();
    const timestamp = msg.sent_at || msg.received_at,
      date = timestamp ? new Date(timestamp) : null;
    const voice =
      msg.attachment_id &&
      ["Voice note", "🎤 Voice Note"].includes(msg.plaintext);
    const title = String(msg.plaintext || "Attachment").replace(
      /^Sent an attachment: /,
      "",
    );
    const sent = msg.direction === "sent";
    const status = sent && androidWebView && ["queued", "sent"].includes(msg.status)
      ? ["Waiting for peer", statuses[msg.status][1]]
      : sent ? statuses[msg.status] : undefined;
    return (
      <SwipeableMessage
        sent={sent}
        detail={[date?.toLocaleTimeString(undefined,{hour:"2-digit",minute:"2-digit",second:"2-digit"}),status?.[0]].filter(Boolean).join(" · ")}
        className={`message-bubble ${sent ? "sent" : "received"} ${msg.status === "queued" ? "queued" : ""}`}
        initial={enter&&!reducedMotion?{ opacity: 0, y: 8, scale:.97 }:false}
        animate={{ opacity: 1, y: 0, scale:1 }}
        transition={reducedMotion?{duration:0}:SPRING_GENTLE}
      >
        {!msg.attachment_id && <p className="message-text">{msg.plaintext}</p>}
        {msg.attachment_id &&
          (voice && msg.attachment_ready ? (
            <VoiceNote
              src={"/api/attachments/" + msg.attachment_id + "/decrypt?play=1"}
            />
          ) : (
            <>
            {!!msg.attachment_ready && !voice && msg.file_size > 0 && msg.file_size <= imagePreviewLimit &&
              imageTypes[title.split(".").at(-1)?.toLowerCase() ?? ""] &&
              <AttachmentImage id={msg.attachment_id} filename={title} />}
            <div className="attachment-card">
              <span className="file-icon">
                {msg.attachment_ready ? <FileCheck2 size={22} strokeWidth={1.6} /> : <span className="attachment-progress" aria-hidden="true" />}
              </span>
              <span>
                <strong>{voice ? "Voice note" : title}</strong>
                <small>
                  {msg.file_size != null
                    ? `${(msg.file_size / 1024).toFixed(1)} KiB · `
                    : ""}
                  {msg.attachment_ready
                    ? "Integrity verified"
                    : "Downloading · retries automatically"}
                </small>
              </span>
              {!!msg.attachment_ready && (
                <a
                  className="icon-button"
                  aria-label={`Download ${title}`}
                  href={
                    "/api/attachments/" +
                    msg.attachment_id +
                    "/decrypt?download=1"
                  }
                  download
                >
                  <Download size={18} />
                </a>
              )}
            </div>
            </>
          ))}
        {voice && !!msg.attachment_ready && (
          <a
            className="voice-download"
            href={
              "/api/attachments/" + msg.attachment_id + "/decrypt?download=1"
            }
            download
          >
            <Download size={13} /> Save voice note
          </a>
        )}
        <footer className="message-meta">
          <span>
            {date?.toLocaleTimeString(undefined, {
              hour: "2-digit",
              minute: "2-digit",
            })}
          </span>
          {sent ? (
            <span
              className={`message-status status-${msg.status}`}
              title={status?.[1]}
            >
              <StatusIcon status={msg.status} />
              {status?.[0] ?? "Sent"}
            </span>
          ) : (
            <span className="message-status" title="Decrypted on this device">
              <LockKeyhole size={11} />
              <span className="visually-hidden">Decrypted</span>
            </span>
          )}
        </footer>
        {onRetry && (msg.status === "queued" || msg.status === "send_failed") && (
          <button type="button" className="message-retry" aria-label="Retry sending message" onClick={() => onRetry(msg)}>Retry</button>
        )}
        {!androidWebView && msg.status === "queued" && (
          <p className="queued-note">
            Waiting for the relay. Retries while the app is open and your vault
            is unlocked.
          </p>
        )}
      </SwipeableMessage>
    );
  },
  (before, after) => before.enter===after.enter&&before.onRetry===after.onRetry&&fields.every((key) => before.msg[key] === after.msg[key]),
);
