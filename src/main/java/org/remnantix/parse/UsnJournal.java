package org.remnantix.parse;

import static org.remnantix.core.Bytes.i32;
import static org.remnantix.core.Bytes.i64;
import static org.remnantix.core.Bytes.isZero;
import static org.remnantix.core.Bytes.u16;
import static org.remnantix.core.Bytes.u32;

import java.io.IOException;
import java.util.function.BooleanSupplier;
import org.remnantix.core.ByteSource;
import org.remnantix.core.Bytes;

/** The NTFS change journal ($UsnJrnl:$J): what happened to which file, and when. */
public final class UsnJournal {

    public static final int OVERWRITE = 0x1;
    public static final int EXTEND = 0x2;
    public static final int TRUNCATE = 0x4;
    public static final int CREATE = 0x100;
    public static final int DELETE = 0x200;
    public static final int RENAME_OLD = 0x1000;
    public static final int RENAME_NEW = 0x2000;
    public static final int BASIC_INFO = 0x8000;
    public static final int CLOSE = 0x80000000;

    private static final int PAGE = 4096;
    private static final int PIECE = 1024 * PAGE;
    private static final long LOW48 = (1L << 48) - 1;

    /** One entry; the same object is used again for the next one. */
    public static final class Entry {
        public long file;
        public int sequence;
        public long parent;
        public int parentSequence;
        public long ticks;
        public int reason;
        public int attributes;
        private byte[] buffer;
        private int nameAt;
        private int nameLength;

        public String name() {
            return Bytes.utf16(buffer, nameAt, nameLength);
        }

        public double time() {
            return Bytes.unix(ticks);
        }

        /** Identifies the file even after its MFT record was used again. */
        public long key() {
            return file << 16 | sequence;
        }
    }

    public interface Visitor {
        void entry(Entry e);
    }

    /** What was read: number of entries, first and last time, and whether older entries were left out. */
    public record Summary(long entries, double first, double last, boolean cut) {
    }

    private UsnJournal() {
    }

    /**
     * Where the stored entries begin. Windows releases the old front of the journal, which then reads as
     * zeros and can be many gigabytes long; every page after it holds at least one entry.
     */
    static long start(ByteSource s) throws IOException {
        long pages = (s.size() + PAGE - 1) / PAGE;
        long high = pages;
        while (high > 0 && pages - high < 256 && !hasData(s, high - 1)) {
            high--;                                             // an unused tail
        }
        if (high == 0 || !hasData(s, high - 1)) {
            return -1;
        }
        high--;
        long low = 0;
        while (low < high) {
            long mid = (low + high) >>> 1;
            if (hasData(s, mid)) {
                high = mid;
            } else {
                low = mid + 1;
            }
        }
        return low * PAGE;
    }

    private static boolean hasData(ByteSource s, long page) throws IOException {
        byte[] b = new byte[PAGE];
        int n = s.read(page * PAGE, b, PAGE);
        return !isZero(b, 0, n);
    }

    public static Summary walk(ByteSource s, long newest, BooleanSupplier cancelled, Visitor visitor) throws IOException {
        long at = start(s);
        if (at < 0) {
            return new Summary(0, 0, 0, false);
        }
        boolean cut = s.size() - at > newest;
        if (cut) {
            at = s.size() - newest & -PAGE;
        }
        Entry e = new Entry();
        long entries = 0;
        double first = 0;
        byte[] b = new byte[PIECE];
        e.buffer = b;
        for (; at < s.size() && !cancelled.getAsBoolean(); at += PIECE) {
            int size = s.read(at, b, PIECE);
            int off = 0;
            while (off + 60 <= size) {
                long length = u32(b, off);
                if (length == 0) {
                    off = (off & -PAGE) + PAGE;
                    continue;
                }
                int major = u16(b, off + 4);
                int head = major == 2 ? 60 : major == 3 ? 76 : major == 4 ? 56 : 0;
                if ((length & 7) != 0 || length > PAGE || off + length > size || head == 0 || length < head) {
                    off += 8;
                    continue;
                }
                if (major != 4) {
                    int wide = major == 3 ? 8 : 0;
                    int p = off + 24 + 2 * wide;
                    e.nameLength = u16(b, p + 32);
                    int nameAt = u16(b, p + 34);
                    if (nameAt < head || nameAt + e.nameLength > length) {
                        off += 8;
                        continue;
                    }
                    long ref = i64(b, off + 8);
                    long parent = i64(b, off + 16 + wide);
                    e.file = ref & LOW48;
                    e.sequence = (int) (ref >>> 48);
                    e.parent = parent & LOW48;
                    e.parentSequence = (int) (parent >>> 48);
                    e.ticks = i64(b, p + 8);
                    e.reason = i32(b, p + 16);
                    e.attributes = i32(b, p + 28);
                    e.nameAt = off + nameAt;
                    if (entries++ == 0) {
                        first = e.time();
                    }
                    visitor.entry(e);
                }
                off += (int) length;
            }
        }
        return new Summary(entries, first, entries > 0 ? e.time() : 0, cut);
    }
}
