package org.remnantix.parse;

import static org.remnantix.core.Bytes.i32;
import static org.remnantix.core.Bytes.i64;
import static org.remnantix.core.Bytes.is;
import static org.remnantix.core.Bytes.u16;
import static org.remnantix.core.Bytes.u32;
import static org.remnantix.core.Bytes.u8;

import java.io.IOException;
import java.util.function.BooleanSupplier;
import org.remnantix.core.ByteSource;

/**
 * The NTFS master file table. NTFS keeps two sets of times for a file: the visible ones, which Autopsy shows
 * and any program can change, and a second set that only the kernel writes.
 */
public final class Mft {

    public static final int IN_USE = 1;
    public static final int FOLDER = 2;
    public static final int HAS_VISIBLE = 4;
    public static final int HAS_KERNEL = 8;
    public static final int EXTENSION = 16;

    private static final long LOW48 = (1L << 48) - 1;
    private static final int BYTES_PER_RECORD = 53;

    /** Both sets of times of one file, in FILETIME ticks: created, modified, changed, accessed. */
    public record Times(long[] visible, long[] kernel, int sequence) {
    }

    public final int count;
    /** Records the table holds beyond {@link #count}; not zero only when memory is short. */
    public final long skipped;
    public final long[] created;
    public final long[] modified;
    public final long[] changed;
    public final long[] accessed;
    public final long[] born;
    public final int[] parent;
    public final short[] sequence;
    public final byte[] flags;
    private int torn;
    private int unread;

    private Mft(int count, long skipped) {
        this.count = count;
        this.skipped = skipped;
        created = new long[count];
        modified = new long[count];
        changed = new long[count];
        accessed = new long[count];
        born = new long[count];
        parent = new int[count];
        sequence = new short[count];
        flags = new byte[count];
    }

    public int torn() {
        return torn;
    }

    /** Records that Autopsy could not read from the disk. */
    public int unread() {
        return unread;
    }

    /** An existing file (no folder, no system file) for which both sets of times are known. */
    public boolean comparable(int i) {
        return i >= 24 && (flags[i] & (IN_USE | FOLDER | HAS_VISIBLE | HAS_KERNEL | EXTENSION)) == (IN_USE | HAS_VISIBLE | HAS_KERNEL);
    }

    public static int recordSize(ByteSource source) throws IOException {
        byte[] head = new byte[48];
        if (source.read(0, head, head.length) < head.length || !is(head, 0, "FILE")) {
            throw new IOException("the first MFT record is damaged");
        }
        int size = i32(head, 28);
        return size == 2048 || size == 4096 ? size : 1024;
    }

    public static Mft read(ByteSource source, BooleanSupplier cancelled) throws IOException {
        int size = recordSize(source);
        long total = source.size() / size;
        long room = Math.max(1 << 16, Runtime.getRuntime().maxMemory() / 4 / BYTES_PER_RECORD);
        int count = (int) Math.min(Math.min(total, room), Integer.MAX_VALUE - 16);
        Mft m = new Mft(count, total - count);
        byte[] buffer = new byte[4096 * size];
        for (int first = 0; first < count && !cancelled.getAsBoolean(); first += 4096) {
            int wanted = Math.min(4096, count - first);
            int n;
            try {
                n = source.read((long) first * size, buffer, wanted * size) / size;
            } catch (IOException e) {                          // one bad place on the disk must not hide the rest
                if (first == 0) {
                    throw e;
                }
                n = 0;
            }
            m.unread += wanted - n;
            for (int i = 0; i < n; i++) {
                m.add(first + i, buffer, i * size, size);
            }
        }
        return m;
    }

    /** Undoes the protection NTFS puts on the end of each sector; false when the record is damaged. */
    static boolean repair(byte[] b, int at, int size) {
        int off = u16(b, at + 4);
        int n = u16(b, at + 6);
        int sectors = size >> 9;
        if (n != sectors + 1 || off + 2 * n > 510) {
            return false;
        }
        int check = u16(b, at + off);
        for (int k = 1; k <= sectors; k++) {
            if (u16(b, at + 512 * k - 2) != check) {
                return false;
            }
        }
        for (int k = 1; k <= sectors; k++) {
            b[at + 512 * k - 2] = b[at + off + 2 * k];
            b[at + 512 * k - 1] = b[at + off + 2 * k + 1];
        }
        return true;
    }

    private void add(int index, byte[] b, int at, int size) {
        if (!is(b, at, "FILE")) {
            return;
        }
        if (!repair(b, at, size)) {
            torn++;
            return;
        }
        int f = u16(b, at + 22) & (IN_USE | FOLDER);
        sequence[index] = (short) u16(b, at + 16);
        if ((i64(b, at + 32) & LOW48) != 0) {
            flags[index] = (byte) (f | EXTENSION);
            return;
        }
        int space = -1;
        int used = (int) Math.min(u32(b, at + 24), size);
        for (int a = u16(b, at + 20); a + 24 <= used; ) {
            int type = i32(b, at + a);
            long length = u32(b, at + a + 4);
            if (type == -1 || length < 24 || a + length > used) {
                break;
            }
            int end = a + (int) length;
            int content = a + u16(b, at + a + 20);
            boolean inside = b[at + a + 8] == 0;
            if (type == 0x10 && inside && (f & HAS_VISIBLE) == 0 && content + 32 <= end) {
                created[index] = i64(b, at + content);
                modified[index] = i64(b, at + content + 8);
                changed[index] = i64(b, at + content + 16);
                accessed[index] = i64(b, at + content + 24);
                f |= HAS_VISIBLE;
            } else if (type == 0x30 && inside && content + 66 <= end) {
                int ns = u8(b, at + content + 65);
                if ((f & HAS_KERNEL) == 0 || space == 2 && ns != 2) {          // prefer the long name
                    parent[index] = (int) (i64(b, at + content) & 0x7FFFFFFF);
                    born[index] = i64(b, at + content + 8);
                    f |= HAS_KERNEL;
                    space = ns;
                }
            }
            a = end;
        }
        flags[index] = (byte) f;
    }

    /** Both sets of times of a single record, for display; null when it cannot be read. */
    public static Times times(ByteSource source, long record) throws IOException {
        int size = recordSize(source);
        byte[] b = new byte[size];
        if (source.read(record * size, b, size) < size || !is(b, 0, "FILE") || !repair(b, 0, size)) {
            return null;
        }
        long[] visible = null;
        long[] kernel = null;
        int space = -1;
        int used = (int) Math.min(u32(b, 24), size);
        for (int a = u16(b, 20); a + 24 <= used; ) {
            int type = i32(b, a);
            long length = u32(b, a + 4);
            if (type == -1 || length < 24 || a + length > used) {
                break;
            }
            int end = a + (int) length;
            int c = a + u16(b, a + 20);
            if (b[a + 8] == 0 && type == 0x10 && visible == null && c + 32 <= end) {
                visible = new long[]{i64(b, c), i64(b, c + 8), i64(b, c + 16), i64(b, c + 24)};
            } else if (b[a + 8] == 0 && type == 0x30 && c + 66 <= end && (kernel == null || space == 2 && u8(b, c + 65) != 2)) {
                kernel = new long[]{i64(b, c + 8), i64(b, c + 16), i64(b, c + 24), i64(b, c + 32)};
                space = u8(b, c + 65);
            }
            a = end;
        }
        return visible == null && kernel == null ? null : new Times(visible, kernel, u16(b, 16));
    }
}
