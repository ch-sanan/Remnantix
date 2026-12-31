package org.remnantix.parse;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.BooleanSupplier;
import org.remnantix.core.ByteSource;
import org.remnantix.core.Bytes;

/**
 * Older copies of file records (inodes) in the journal of an ext4 file system. Linux writes every change of a record
 * to the journal first, and the copies stay there until the journal comes round again.
 */
public final class ExtJournal {

    /**
     * A file record at one moment.
     *
     * @param order   number of the journal transaction, or Long.MAX_VALUE for the record on the disk
     * @param written when the copy was written, in seconds since 1970; 0 for the record on the disk
     * @param owner   random number that the record gets with each new file
     */
    public record Version(long order, double written, int mode, int links, long owner, long size, double modified, double changed, double created) {

        public boolean isFile() {
            return (mode & 0xF000) == 0x8000 && links > 0;
        }

        boolean same(Version v) {
            return mode == v.mode && links == v.links && owner == v.owner && size == v.size && sameTimes(v);
        }

        public boolean sameTimes(Version v) {
            return modified == v.modified && changed == v.changed && created == v.created;
        }
    }

    /**
     * What the first block of the file system says about its use. Times are in seconds since 1970, 0 when unknown.
     *
     * @param place   the folder in which the file system was opened last
     * @param opened  when it was opened last for writing
     * @param made    when the file system was made
     * @param journal when its journal was made; 0 when it has none
     */
    public record State(String place, double opened, double made, double journal) {
    }

    /** Null when this is not ext4. */
    public static State state(ByteSource disk) throws IOException {
        byte[] s = new byte[1024];
        if (disk.read(1024, s, 1024) < 1024 || Bytes.u16(s, 56) != 0xEF53) {
            return null;
        }
        String place = new String(s, 136, 64, java.nio.charset.StandardCharsets.UTF_8);
        int end = place.indexOf('\0');
        ExtJournal j = new ExtJournal(disk);
        byte[] r = j.open() ? j.record(Bytes.u32(s, 224)) : null;
        return new State(end < 0 ? place : place.substring(0, end), Bytes.u32(s, 44), Bytes.u32(s, 264), r == null ? 0 : Math.max(Bytes.u32(r, 12), Bytes.u32(r, 16)));
    }

    private static final int MAGIC = 0xC03B3998;
    private static final int DESCRIPTOR = 1;
    private static final int COMMIT = 2;
    private static final int REVOKE = 5;
    private static final int MAX_VERSIONS = 1_500_000;
    private static final int PIECE = 1 << 20;

    /** Copies per record number, oldest first. */
    public final Map<Long, List<Version>> history = new HashMap<>();
    /** False when changes still wait in the journal, so that the records on the disk may be out of date. */
    public boolean settled;
    public double oldest = Double.MAX_VALUE;
    public double newest;
    public int copies;
    /** Where the clock went back between two transactions: the time before and the time after. */
    public final List<double[]> back = new ArrayList<>();
    private final TreeMap<Long, Double> times = new TreeMap<>();

    private final ByteSource disk;
    private int block;
    private int recordSize;
    private long recordsPerGroup;
    private final TreeMap<Long, Integer> tables = new TreeMap<>();      // first block of the record table -> group
    private long[] tableOf;
    private long[][] places;                                   // of the journal: first block in the journal, first block on the disk, length
    private final byte[] piece = new byte[PIECE];
    private long pieceAt = -1;
    private int pieceLength;

    private ExtJournal(ByteSource disk) {
        this.disk = disk;
    }

    /** Null when the file system has no journal that can be read this way. */
    public static ExtJournal read(ByteSource disk, BooleanSupplier cancelled) throws IOException {
        ExtJournal j = new ExtJournal(disk);
        return j.open() && j.scan(cancelled) ? j : null;
    }

    private boolean open() throws IOException {
        byte[] s = new byte[1024];
        if (disk.read(1024, s, 1024) < 1024 || Bytes.u16(s, 56) != 0xEF53) {
            return false;
        }
        int features = Bytes.i32(s, 96);
        block = 1024 << Math.min(6, Bytes.i32(s, 24));
        recordSize = Bytes.u16(s, 88);
        recordsPerGroup = Bytes.u32(s, 40);
        long journal = Bytes.u32(s, 224);
        // Without a journal, with one on another disk, or with descriptors in unusual places
        if ((Bytes.i32(s, 92) & 4) == 0 || journal == 0 || (features & 0x10) != 0 || recordSize < 160 || recordSize > block || recordsPerGroup == 0) {
            return false;
        }
        boolean fastCommits = (Bytes.i32(s, 92) & 0x400) != 0;
        boolean errors = (Bytes.u16(s, 58) & 2) != 0;
        settled = (features & 4) == 0 && !fastCommits && !errors;
        int size = (features & 0x80) != 0 ? Math.max(32, Bytes.u16(s, 254)) : 32;
        long groups = (Bytes.u32(s, 0) + recordsPerGroup - 1) / recordsPerGroup;
        if (groups > 4_000_000 || size > block) {
            return false;
        }
        byte[] d = new byte[(int) groups * size];
        if (disk.read((Bytes.u32(s, 20) + 1) * block, d, d.length) < d.length) {
            return false;
        }
        tableOf = new long[(int) groups];
        for (int g = 0; g < groups; g++) {
            tableOf[g] = Bytes.u32(d, g * size + 8) | (size >= 64 ? Bytes.u32(d, g * size + 40) << 32 : 0);
            tables.put(tableOf[g], g);
        }
        byte[] r = record(journal);
        if (r == null || (Bytes.i32(r, 32) & 0x80000) == 0) {
            return false;                                      // the old way of storing places, as in ext3
        }
        List<long[]> found = new ArrayList<>();
        places(Arrays.copyOfRange(r, 40, 100), found, 0);
        found.sort(Comparator.comparingLong(p -> p[0]));
        places = found.toArray(long[][]::new);
        return places.length > 0;
    }

    private byte[] record(long number) throws IOException {
        long group = (number - 1) / recordsPerGroup;
        if (number < 1 || group >= tableOf.length) {
            return null;
        }
        byte[] r = new byte[recordSize];
        return disk.read(tableOf[(int) group] * block + (number - 1) % recordsPerGroup * recordSize, r, recordSize) == recordSize ? r : null;
    }

    private void places(byte[] node, List<long[]> out, int level) throws IOException {
        if (Bytes.u16(node, 0) != 0xF30A || level > 5) {
            return;
        }
        int n = Math.min(Bytes.u16(node, 2), node.length / 12 - 1);
        boolean leaf = Bytes.u16(node, 6) == 0;
        for (int i = 1; i <= n; i++) {
            int at = i * 12;
            if (leaf) {
                int length = Bytes.u16(node, at + 4);
                out.add(new long[]{Bytes.u32(node, at), (long) Bytes.u16(node, at + 6) << 32 | Bytes.u32(node, at + 8), length > 32768 ? length - 32768 : length});
            } else {
                byte[] next = new byte[block];
                if (disk.read(((long) Bytes.u16(node, at + 8) << 32 | Bytes.u32(node, at + 4)) * block, next, block) == block) {
                    places(next, out, level + 1);
                }
            }
        }
    }

    // ---------------------------------------------------------------- the journal, whose numbers are big-endian

    private static int big(byte[] b, int at) {
        return Integer.reverseBytes(Bytes.i32(b, at));
    }

    /** Makes a block of the journal available in {@link #piece} and returns where it starts, or -1. */
    private int load(long number) throws IOException {
        for (long[] p : places) {
            if (number < p[0] || number >= p[0] + p[2]) {
                continue;
            }
            long at = (p[1] + number - p[0]) * block;
            if (pieceAt < 0 || at < pieceAt || at + block > pieceAt + pieceLength) {
                int wanted = (int) Math.min(PIECE, (p[0] + p[2] - number) * block);
                pieceLength = disk.read(at, piece, wanted);
                pieceAt = at;
                if (pieceLength < block) {
                    pieceAt = -1;
                    return -1;
                }
            }
            return (int) (at - pieceAt);
        }
        return -1;
    }

    private boolean scan(BooleanSupplier cancelled) throws IOException {
        int p = load(0);
        if (p < 0 || big(piece, p) != MAGIC || big(piece, p + 12) != block) {
            return false;
        }
        long length = big(piece, p + 16) & 0xFFFFFFFFL;
        long first = big(piece, p + 20) & 0xFFFFFFFFL;
        int features = big(piece, p + 4) == 4 ? big(piece, p + 40) : 0;
        boolean wide = (features & 2) != 0;
        boolean v3 = (features & 16) != 0;
        int tag = v3 ? 16 : 8 + ((features & 8) != 0 ? 2 : 0) + (wide ? 4 : 0);
        settled &= (features & 32) == 0 && big(piece, p + 28) == 0 && big(piece, p + 32) == 0;
        if (first < 1 || first >= length) {
            return false;
        }
        long round = length - first;
        List<Object[]> waiting = new ArrayList<>();            // record number and copy, until the transaction is complete
        long transaction = -1;
        byte[] table = new byte[block];
        long i = first;
        // A transaction at the end goes on at the beginning, so the end of the round is not the end of it.
        while (i < first + round || transaction >= 0 && i < first + 2 * round) {
            if (cancelled.getAsBoolean() || copies > MAX_VERSIONS) {
                break;
            }
            p = load(first + (i - first) % round);
            if (p < 0 || big(piece, p) != MAGIC) {
                transaction = -1;
                waiting.clear();
                i++;
                continue;
            }
            int type = big(piece, p + 4);
            long number = big(piece, p + 8) & 0xFFFFFFFFL;
            if (number != transaction) {
                waiting.clear();
                transaction = number;
            }
            if (type == COMMIT) {
                double time = (((long) big(piece, p + 48) << 32) | big(piece, p + 52) & 0xFFFFFFFFL) + big(piece, p + 56) / 1e9;
                commit(waiting, number, time);
                waiting.clear();
                transaction = -1;
            } else if (type == DESCRIPTOR) {
                byte[] d = Arrays.copyOfRange(piece, p, p + block);
                long data = i + 1;
                for (int at = 12; at + tag <= block; data++) {
                    int flags = v3 ? big(d, at + 4) : big(d, at + 4) & 0xFFFF;
                    long target = big(d, at) & 0xFFFFFFFFL | (wide ? (long) big(d, at + 8) << 32 : 0);
                    Map.Entry<Long, Integer> t = tables.floorEntry(target);
                    long inside = t == null ? Long.MAX_VALUE : (target - t.getKey()) * block / recordSize;
                    if (inside < recordsPerGroup) {
                        int q = load(first + (data - first) % round);
                        if (q >= 0) {
                            System.arraycopy(piece, q, table, 0, block);
                            if ((flags & 1) != 0) {
                                table[0] = (byte) 0xC0;        // hidden in the journal, because it looks like a journal block
                                table[1] = 0x3B;
                                table[2] = 0x39;
                                table[3] = (byte) 0x98;
                            }
                            for (int r = 0; r + recordSize <= block; r += recordSize) {
                                Version v = version(table, r, number, 0);
                                if (v != null) {
                                    waiting.add(new Object[]{t.getValue() * recordsPerGroup + inside + r / recordSize + 1, v});
                                }
                            }
                        }
                    }
                    at += tag + ((flags & 2) == 0 ? 16 : 0);
                    if ((flags & 8) != 0) {
                        data++;
                        break;
                    }
                }
                i = data;
                continue;
            } else if (type != REVOKE) {
                transaction = -1;
            }
            i++;
        }
        Map.Entry<Long, Double> before = null;
        for (Map.Entry<Long, Double> t : times.entrySet()) {
            if (before != null && before.getValue() - t.getValue() > 120) {
                back.add(new double[]{before.getValue(), t.getValue()});
            }
            before = t;
        }
        for (List<Version> h : history.values()) {
            h.sort(Comparator.comparingLong(Version::order));
            for (int k = h.size() - 1; k > 0; k--) {
                if (h.get(k).same(h.get(k - 1))) {
                    h.remove(k);
                }
            }
        }
        return true;
    }

    private void commit(List<Object[]> waiting, long order, double time) {
        if (time <= 0) {
            return;
        }
        times.put(order, time);
        for (Object[] w : waiting) {
            Version v = (Version) w[1];
            List<Version> h = history.computeIfAbsent((Long) w[0], k -> new ArrayList<>(2));
            if (h.isEmpty() || !h.get(h.size() - 1).same(v) || h.get(h.size() - 1).order > order) {
                h.add(new Version(order, time, v.mode, v.links, v.owner, v.size, v.modified, v.changed, v.created));
                copies++;
            }
        }
        if (!waiting.isEmpty()) {
            oldest = Math.min(oldest, time);
            newest = Math.max(newest, time);
        }
    }

    private Version version(byte[] b, int at, long order, double written) {
        int mode = Bytes.u16(b, at);
        if (mode == 0) {
            return null;
        }
        boolean full = recordSize > 128 && Bytes.u16(b, at + 128) >= 24;
        return new Version(order, written, mode, Bytes.u16(b, at + 26), Bytes.u32(b, at + 100), Bytes.u32(b, at + 4) | Bytes.u32(b, at + 108) << 32,
                time(b, at + 16, full ? at + 136 : -1), time(b, at + 12, full ? at + 132 : -1), full ? time(b, at + 144, at + 148) : 0);
    }

    private static double time(byte[] b, int at, int extra) {
        int x = extra < 0 ? 0 : Bytes.i32(b, extra);
        return Bytes.i32(b, at) + ((long) (x & 3) << 32) + (x >>> 2) / 1e9;
    }

    /** The record as it is on the disk now; null when it is not in use. */
    public Version onDisk(long number) throws IOException {
        byte[] r = record(number);
        return r == null ? null : version(r, 0, Long.MAX_VALUE, 0);
    }
}
