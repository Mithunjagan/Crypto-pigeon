package app.cryptopigeon.nativeclient;

import java.io.*;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.HashMap;
import java.util.Map;

/** Stores only nonce digests and expiry times outside the encrypted vault. */
final class OnionNonceJournal {
    private static final int RECORD_BYTES = 40;
    private static final int MAX_ENTRIES = 65_536;
    private final File file;
    private final Map<String, Long> seen = new HashMap<>();
    private int records;

    OnionNonceJournal(File file, long now) throws IOException {
        this.file = file;
        try (RandomAccessFile journal = new RandomAccessFile(file, "rw")) {
            long length = journal.length();
            if (length > (long) MAX_ENTRIES * RECORD_BYTES) throw new IOException("TOR_NONCE_JOURNAL_INVALID");
            records = (int) (length / RECORD_BYTES);
            if (length % RECORD_BYTES != 0) {
                journal.setLength((long) records * RECORD_BYTES);
                journal.getFD().sync();
            }
            for (int index = 0; index < records; index++) {
                long expiry = journal.readLong();
                byte[] digest = new byte[32];
                journal.readFully(digest);
                if (expiry >= now) seen.merge(Crypto.hex(digest), expiry, Math::max);
            }
        }
        if (records != seen.size()) compact(now);
    }

    private static String digest(String sender, String nonce) {
        return Crypto.hex(Crypto.sha256(Crypto.utf8(sender + ":" + nonce)));
    }

    synchronized void restore(String sender, String nonce, long expires, long now) throws IOException {
        if (expires >= now && !seen.containsKey(digest(sender, nonce))) append(digest(sender, nonce), expires, now);
    }

    synchronized boolean claim(String sender, String nonce, long timestamp, long now) throws IOException {
        if (!OnionRequestGate.inWindow(now, timestamp)) return false;
        String digest = digest(sender, nonce);
        Long expiry = seen.get(digest);
        if (expiry != null && expiry >= now) return false;
        append(digest, now + OnionRequestGate.NONCE_RETENTION_MS, now);
        return true;
    }

    private void append(String digest, long expires, long now) throws IOException {
        if (records >= seen.size() + 256 || records >= MAX_ENTRIES) compact(now);
        if (records >= MAX_ENTRIES) throw new IOException("TOR_NONCE_JOURNAL_FULL");
        try (RandomAccessFile journal = new RandomAccessFile(file, "rw")) {
            // Overwrite a partial record if the previous append failed.
            journal.seek((long) records * RECORD_BYTES);
            journal.writeLong(expires);
            journal.write(Crypto.unhex(digest));
            journal.getFD().sync();
        }
        seen.put(digest, expires);
        records++;
    }

    synchronized void prune(long now) throws IOException {
        if (seen.values().stream().anyMatch(expires -> expires < now)) compact(now);
    }

    private void compact(long now) throws IOException {
        File staged = File.createTempFile("tor-nonces-", ".tmp", file.getParentFile());
        try {
            try (FileOutputStream disk = new FileOutputStream(staged);
                 DataOutputStream output = new DataOutputStream(new BufferedOutputStream(disk))) {
                for (Map.Entry<String, Long> entry : seen.entrySet()) {
                    if (entry.getValue() < now) continue;
                    output.writeLong(entry.getValue());
                    output.write(Crypto.unhex(entry.getKey()));
                }
                output.flush();
                disk.getFD().sync();
            }
            Files.move(staged.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            seen.values().removeIf(expires -> expires < now);
            records = seen.size();
        } finally {
            Files.deleteIfExists(staged.toPath());
        }
    }
}
