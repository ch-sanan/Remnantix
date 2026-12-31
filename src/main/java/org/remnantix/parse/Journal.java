package org.remnantix.parse;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.function.BooleanSupplier;
import org.remnantix.core.ByteSource;
import org.remnantix.core.Bytes;

/** A file of the systemd journal, the main log of most Linux systems (format: https://systemd.io/JOURNAL_FILE_FORMAT). */
public final class Journal {

    /** The fields of an entry that Remnantix uses. */
    public enum Field {
        MESSAGE, SYSLOG_IDENTIFIER, SYSLOG_FACILITY, COMM("_COMM");

        private final byte[] prefix;

        Field() {
            prefix = (name() + "=").getBytes(StandardCharsets.US_ASCII);
        }

        Field(String name) {
            prefix = (name + "=").getBytes(StandardCharsets.US_ASCII);
        }
    }

    /**
     * One log entry.
     *
     * @param number    running number, shared by all files of the same journal
     * @param time      seconds since 1970
     * @param sinceBoot seconds since the computer was started; it cannot be set by anybody
     * @param boot      identifies the start of the computer
     * @param text      values in the order of {@link Field}, null when missing
     */
    public record Entry(long number, double time, double sinceBoot, String boot, String[] text) {
        public String get(Field f) {
            return text[f.ordinal()];
        }
    }

    public interface Reader {
        void entry(Entry e);
    }

    private static final int DATA = 1;
    private static final int ENTRY = 3;
    private static final int ENTRY_ARRAY = 6;
    private static final int MAX_TEXT = 4096;
    private static final long MAX_KEPT = 64L << 20;
    private static final Field[] FIELDS = Field.values();

    /** Entries with the same id belong to one series of running numbers. */
    public final String series;
    /** True when the file was in use when the disk was acquired or the power failed: its end may be unfinished. */
    public final boolean open;
    public final long firstNumber;
    public final long lastNumber;
    /** How many entries the file says it has, how many are listed in its table of contents, and how many there are. */
    public final long stated;
    public long listed;
    public long found;
    /** Texts whose checksum does not fit, and the first of them. */
    public int altered;
    public String firstAltered;
    /** True when a damaged part stopped the reading. */
    public boolean broken;
    /** True when the journal was too large to keep all texts. */
    public boolean shortened;

    private final ByteSource source;
    private final byte[] key;
    private final boolean keyed;
    private final boolean compact;
    private final long start;
    private final long end;
    private final long contents;
    private final byte[] piece = new byte[1 << 20];
    private long pieceAt = -1;
    private int pieceLength;
    private long[] offsets = new long[1024];
    private String[] texts = new String[1024];
    private byte[] kinds = new byte[1024];
    private int count;
    private long kept;
    private long bootA;
    private long bootB;
    private String boot = "";

    private Journal(ByteSource s, byte[] h) {
        source = s;
        int flags = Bytes.i32(h, 12);
        keyed = (flags & 4) != 0;
        compact = (flags & 16) != 0;
        open = h[16] == 1;
        key = Arrays.copyOfRange(h, 24, 40);
        series = HexFormat.of().formatHex(h, 72, 88);
        start = Bytes.i64(h, 88);
        end = Math.min(s.size(), start + Math.max(0, Bytes.i64(h, 96)));
        stated = Bytes.i64(h, 152);
        lastNumber = Bytes.i64(h, 160);
        firstNumber = Bytes.i64(h, 168);
        contents = Bytes.i64(h, 176);
    }

    /** The journal in this file, or null when it is something else. */
    public static Journal open(ByteSource s) throws IOException {
        byte[] h = s.readAll(272);
        if (h.length < 208 || !Bytes.is(h, 0, "LPKSHHRH")) {
            return null;
        }
        Journal j = new Journal(s, h);
        return j.start >= 208 && j.start < 65536 ? j : null;
    }

    /** Reads all entries in the order in which they were written. */
    public void read(Reader reader, BooleanSupplier cancelled) throws IOException {
        long at = start;
        while (at + 16 <= end && !cancelled.getAsBoolean()) {
            int p = need(at, 16);
            int type = p < 0 ? 0 : piece[p];
            long size = p < 0 ? 0 : Bytes.i64(piece, p + 8);
            if (type == 0 && size == 0) {
                break;                                         // the unused rest of the file
            }
            if (type < 1 || type > 7 || size < 16 || at + size > end) {
                broken = true;
                break;
            }
            if (type == DATA) {
                data(at, size, piece[p + 1]);
            } else if (type == ENTRY && size >= 64) {
                entry(at, size, reader);
            }
            at += size + 7 & ~7L;
        }
        contents();
        texts = null;
    }

    /** Makes the bytes available in {@link #piece} and returns where they start, or -1 at the end of the file. */
    private int need(long at, int length) throws IOException {
        if (pieceAt < 0 || at < pieceAt || at + length > pieceAt + pieceLength) {
            pieceAt = at;
            pieceLength = source.read(at, piece, piece.length);
            if (pieceLength < length) {
                pieceAt = -1;
                return -1;
            }
        }
        return (int) (at - pieceAt);
    }

    private void data(long at, long size, byte flags) throws IOException {
        int head = compact ? 72 : 64;
        if (size <= head || (flags & 7) != 0 || size > piece.length) {
            return;                                            // empty, compressed or very large
        }
        int p = need(at, (int) size);
        if (p < 0) {
            return;
        }
        int from = p + head;
        int length = (int) size - head;
        long hash = Bytes.i64(piece, p + 16);
        if (hash != (keyed ? Hash.sip(piece, from, length, key) : Hash.jenkins(piece, from, length))) {
            altered++;
            if (firstAltered == null) {
                firstAltered = new String(piece, from, Math.min(length, 300), StandardCharsets.UTF_8);
            }
        }
        for (Field f : FIELDS) {
            if (starts(from, length, f.prefix)) {
                keep(at, f, new String(piece, from + f.prefix.length, Math.min(length - f.prefix.length, MAX_TEXT), StandardCharsets.UTF_8));
                return;
            }
        }
    }

    private boolean starts(int from, int length, byte[] prefix) {
        return length >= prefix.length && Arrays.equals(piece, from, from + prefix.length, prefix, 0, prefix.length);
    }

    private void keep(long at, Field f, String text) {
        if (kept > MAX_KEPT) {
            shortened = true;
            return;
        }
        if (count == offsets.length) {
            offsets = Arrays.copyOf(offsets, count * 2);
            texts = Arrays.copyOf(texts, count * 2);
            kinds = Arrays.copyOf(kinds, count * 2);
        }
        offsets[count] = at;
        texts[count] = text;
        kinds[count++] = (byte) f.ordinal();
        kept += text.length() + 60L;
    }

    private void entry(long at, long size, Reader reader) throws IOException {
        int p = need(at, (int) Math.min(size, piece.length));
        if (p < 0) {
            return;
        }
        found++;
        String[] text = new String[FIELDS.length];
        int step = compact ? 4 : 16;
        for (long i = 64; i + step <= Math.min(size, piece.length); i += step) {
            // The parts of an entry are always written before the entry, so their places are known and in order.
            long part = compact ? Bytes.u32(piece, (int) (p + i)) : Bytes.i64(piece, (int) (p + i));
            int k = Arrays.binarySearch(offsets, 0, count, part);
            if (k >= 0 && text[kinds[k]] == null) {
                text[kinds[k]] = texts[k];
            }
        }
        if (boot.isEmpty() || bootA != Bytes.i64(piece, p + 40) || bootB != Bytes.i64(piece, p + 48)) {
            bootA = Bytes.i64(piece, p + 40);
            bootB = Bytes.i64(piece, p + 48);
            boot = HexFormat.of().formatHex(piece, p + 40, p + 56);
        }
        reader.entry(new Entry(Bytes.i64(piece, p + 16), Bytes.i64(piece, p + 24) / 1e6, Bytes.i64(piece, p + 32) / 1e6, boot, text));
    }

    /** Counts the entries in the table of contents, which is what journalctl shows. */
    private void contents() throws IOException {
        long at = contents;
        int step = compact ? 4 : 8;
        long before = 0;
        while (at > before && at + 24 <= end) {
            int p = need(at, 24);
            if (p < 0 || piece[p] != ENTRY_ARRAY) {
                broken |= listed < found;
                return;
            }
            long items = (Bytes.i64(piece, p + 8) - 24) / step;
            long next = Bytes.i64(piece, p + 16);
            for (long i = 0; i < items; i++) {
                int q = need(at + 24 + i * step, step);
                long entry = q < 0 ? 0 : compact ? Bytes.u32(piece, q) : Bytes.i64(piece, q);
                if (entry == 0) {
                    break;
                }
                listed++;
            }
            before = at;
            at = next;
        }
    }

    /** The two checksums of the journal format. */
    static final class Hash {

        private Hash() {
        }

        /** SipHash-2-4. */
        static long sip(byte[] b, int from, int length, byte[] key) {
            long k0 = Bytes.i64(key, 0);
            long k1 = Bytes.i64(key, 8);
            long[] v = {k0 ^ 0x736f6d6570736575L, k1 ^ 0x646f72616e646f6dL, k0 ^ 0x6c7967656e657261L, k1 ^ 0x7465646279746573L};
            int whole = length & ~7;
            for (int i = 0; i < whole; i += 8) {
                mix(v, Bytes.i64(b, from + i));
            }
            long last = (long) length << 56;
            for (int i = whole; i < length; i++) {
                last |= (b[from + i] & 0xFFL) << 8 * (i - whole);
            }
            mix(v, last);
            v[2] ^= 0xFF;
            for (int i = 0; i < 4; i++) {
                round(v);
            }
            return v[0] ^ v[1] ^ v[2] ^ v[3];
        }

        private static void mix(long[] v, long m) {
            v[3] ^= m;
            round(v);
            round(v);
            v[0] ^= m;
        }

        private static void round(long[] v) {
            v[0] += v[1];
            v[1] = Long.rotateLeft(v[1], 13) ^ v[0];
            v[0] = Long.rotateLeft(v[0], 32);
            v[2] += v[3];
            v[3] = Long.rotateLeft(v[3], 16) ^ v[2];
            v[0] += v[3];
            v[3] = Long.rotateLeft(v[3], 21) ^ v[0];
            v[2] += v[1];
            v[1] = Long.rotateLeft(v[1], 17) ^ v[2];
            v[2] = Long.rotateLeft(v[2], 32);
        }

        /** Bob Jenkins' lookup3 (hashlittle2) with both seeds 0, as in older journals. */
        static long jenkins(byte[] b, int from, int length) {
            int x = 0xdeadbeef + length;
            int y = x;
            int z = x;
            int i = from;
            int left = length;
            while (left > 12) {
                x += Bytes.i32(b, i);
                y += Bytes.i32(b, i + 4);
                z += Bytes.i32(b, i + 8);
                x -= z;
                x ^= Integer.rotateLeft(z, 4);
                z += y;
                y -= x;
                y ^= Integer.rotateLeft(x, 6);
                x += z;
                z -= y;
                z ^= Integer.rotateLeft(y, 8);
                y += x;
                x -= z;
                x ^= Integer.rotateLeft(z, 16);
                z += y;
                y -= x;
                y ^= Integer.rotateLeft(x, 19);
                x += z;
                z -= y;
                z ^= Integer.rotateLeft(y, 4);
                y += x;
                i += 12;
                left -= 12;
            }
            if (left > 0) {
                int[] w = new int[3];
                for (int k = 0; k < left; k++) {
                    w[k / 4] |= (b[i + k] & 0xFF) << 8 * (k % 4);
                }
                x += w[0];
                y += w[1];
                z += w[2];
                z ^= y;
                z -= Integer.rotateLeft(y, 14);
                x ^= z;
                x -= Integer.rotateLeft(z, 11);
                y ^= x;
                y -= Integer.rotateLeft(x, 25);
                z ^= y;
                z -= Integer.rotateLeft(y, 16);
                x ^= z;
                x -= Integer.rotateLeft(z, 4);
                y ^= x;
                y -= Integer.rotateLeft(x, 14);
                z ^= y;
                z -= Integer.rotateLeft(y, 24);
            }
            return (long) z << 32 | y & 0xFFFFFFFFL;
        }
    }

}
