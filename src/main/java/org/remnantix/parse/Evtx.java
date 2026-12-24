package org.remnantix.parse;

import static org.remnantix.core.Bytes.i32;
import static org.remnantix.core.Bytes.i64;
import static org.remnantix.core.Bytes.is;
import static org.remnantix.core.Bytes.isZero;
import static org.remnantix.core.Bytes.u32;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.function.BooleanSupplier;
import java.util.zip.CRC32;
import org.remnantix.core.ByteSource;
import org.remnantix.core.Bytes;

/** A Windows event log (.evtx): structure, checksums, numbering, and the content of its events. */
public final class Evtx {

    public static final int CHUNK = 65536;
    private static final String FILE_MAGIC = "ElfFile\0";
    private static final String CHUNK_MAGIC = "ElfChnk\0";
    private static final int RECORD_MAGIC = 0x00002A2A;

    /** An event with its content, valid only while it is being visited. */
    public static final class Event {
        public long id;
        public double time;
        public Map<String, String> fields;

        public String get(String field) {
            return fields.getOrDefault(field, "");
        }

        public int eventId() {
            return (int) number(get("EventID"));
        }

        public String provider() {
            return get("Provider@Name");
        }
    }

    public interface Visitor {
        void event(Event e);
    }

    /**
     * What is kept of every event.
     *
     * @param id     number in the record header
     * @param inside number in the event's own content, -1 when it was not decoded
     */
    public record Entry(long id, double time, int chunk, long inside) {
    }

    /** A 64 KB block with a problem. */
    public record BadChunk(int chunk, long offset, String problem) {
    }

    /** A complete event lying inside the event before it. */
    public record Hidden(long id, long insideOf, double time, long offset) {
    }

    /** Set while the log is open: its newest block is then not finished. */
    public final boolean dirty;
    public final long nextRecord;
    /** In the order of their numbers; a full log starts again at its beginning. */
    public final List<Entry> entries = new ArrayList<>();
    public final List<BadChunk> bad = new ArrayList<>();
    public final List<Hidden> hidden = new ArrayList<>();
    private int damaged;

    private Evtx(boolean dirty, long nextRecord) {
        this.dirty = dirty;
        this.nextRecord = nextRecord;
    }

    /** Events whose content could not be decoded. */
    public int damaged() {
        return damaged;
    }

    static long number(String s) {
        if (s.isEmpty() || s.length() > 18) {
            return -1;
        }
        long v = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') {
                return -1;
            }
            v = 10 * v + c - '0';
        }
        return v;
    }

    /**
     * Reads a log. Without a visitor only structure, numbering and times are read.
     *
     * @return null when the file does not start like an event log
     */
    public static Evtx read(ByteSource s, BooleanSupplier cancelled, Visitor visitor) throws IOException {
        byte[] head = new byte[4096];
        if (s.read(0, head, head.length) < head.length || !is(head, 0, FILE_MAGIC)) {
            return null;
        }
        Evtx log = new Evtx((i32(head, 120) & 1) != 0, i64(head, 24));
        byte[] chunk = new byte[CHUNK];
        int index = 0;
        for (long base = 4096; base + CHUNK <= s.size() && !cancelled.getAsBoolean(); base += CHUNK, index++) {
            if (s.read(base, chunk, CHUNK) < CHUNK) {
                break;
            }
            log.chunk(chunk, index, base, visitor);
        }
        log.entries.sort(Comparator.comparingLong(Entry::id));
        return log;
    }

    private void chunk(byte[] b, int index, long base, Visitor visitor) {
        if (!is(b, 0, CHUNK_MAGIC)) {
            if (!isZero(b, 0, 512)) {
                bad.add(new BadChunk(index, base, "block header destroyed"));
            }
            return;
        }
        long free = u32(b, 48);
        CRC32 crc = new CRC32();
        if (free < 512 || free > CHUNK) {
            bad.add(new BadChunk(index, base, "free-space pointer out of range"));
            free = CHUNK;
        } else {
            crc.update(b, 512, (int) free - 512);
            if (crc.getValue() != u32(b, 52)) {
                bad.add(new BadChunk(index, base, "event data does not match its checksum"));
            } else {
                crc.reset();
                crc.update(b, 0, 120);
                crc.update(b, 128, 384);
                if (crc.getValue() != u32(b, 124)) {
                    bad.add(new BadChunk(index, base, "block header does not match its checksum"));
                }
            }
        }
        BinXml decoder = visitor == null ? null : new BinXml(b);
        Event e = new Event();
        int at = 512;
        while (at + 28 <= free && i32(b, at) == RECORD_MAGIC) {
            long size = u32(b, at + 4);
            if (size < 28 || at + size > CHUNK) {
                break;
            }
            int end = at + (int) size;
            e.id = i64(b, at + 8);
            e.time = Bytes.unix(i64(b, at + 16));
            swallowed(b, at, end, e.id, base);
            long inside = -1;
            if (decoder != null) {
                try {
                    e.fields = decoder.decode(at + 24, end - 4);
                    inside = number(e.get("EventRecordID"));
                    visitor.event(e);
                } catch (BinXml.Damaged x) {
                    damaged++;
                }
            }
            entries.add(new Entry(e.id, e.time, index, inside));
            at = end;
        }
    }

    /**
     * Tools such as eventlogedit hide an event by stretching the one before it over it, and repair numbers and
     * checksums. The hidden event itself stays in place.
     */
    private void swallowed(byte[] b, int start, int end, long outer, long base) {
        int size = end - start;
        for (int at = start + 24; at + 28 < end; ) {
            if (i32(b, at) == RECORD_MAGIC) {
                long inner = u32(b, at + 4);
                if (inner >= 28 && inner <= end - at) {
                    long closing = u32(b, at + (int) inner - 4);
                    if (closing == inner || closing == size) {
                        hidden.add(new Hidden(i64(b, at + 8), outer, Bytes.unix(i64(b, at + 16)), base + at));
                        at += (int) inner + 7 & ~7;
                        continue;
                    }
                }
            }
            at += 8;                                           // records start on multiples of 8
        }
    }
}
