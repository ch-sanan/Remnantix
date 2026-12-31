package org.remnantix.parse;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BooleanSupplier;
import org.remnantix.core.ByteSource;
import org.remnantix.core.Bytes;
import org.remnantix.parse.ExtJournal.Version;

/**
 * Reads XFS, the file system of Red Hat, Rocky, Alma and Oracle Linux. Linux writes every change of a file record to the
 * log of the file system first, and the copies stay there until the log comes round again. Numbers are big-endian, but
 * the records in the log are little-endian.
 */
public final class Xfs extends OwnDisk {

    private static final int RECORD = 0xFEEDBABE;
    private static final int SECTOR = 512;
    private static final long MAX_LOG = 1L << 30;
    private static final int MAX_FOLDER = 1 << 28;

    private final ByteSource disk;
    private final byte[] s;
    private final int block;
    private final int recordSize;
    private final int recordBits;                              // file records per block, as a power of two
    private final int groupBits;                               // blocks per group, rounded up to a power of two
    private final long groupBlocks;
    private final int groups;
    private final boolean v5;
    private final boolean types;                               // folders name the type of their files
    private final int folderBlock;
    private final long root;
    private boolean settled;

    private Xfs(ByteSource disk, byte[] s) {
        this.disk = disk;
        this.s = s;
        block = big(s, 4);
        groupBlocks = big(s, 84) & 0xFFFFFFFFL;
        groups = big(s, 88);
        v5 = (big(s, 100) >>> 16 & 15) == 5;
        recordSize = big(s, 104) >>> 16;
        recordBits = s[123];
        groupBits = s[124];
        folderBlock = block << s[192];
        types = v5 ? (big(s, 216) & 1) != 0 : (big(s, 200) & 0x200) != 0;
        root = big64(s, 56);
    }

    static Xfs find(ByteSource disk) throws IOException {
        byte[] s = new byte[512];
        if (disk.read(0, s, 512) < 512 || !Bytes.is(s, 0, "XFSB")) {
            return null;
        }
        Xfs x = new Xfs(disk, s);
        if (x.block < 512 || x.block > 65536 || x.recordSize < 256 || x.recordSize > 4096 || x.groups < 1 || x.groupBlocks < 1 || s[192] < 0 || s[192] > 8
                || x.recordBits < 0 || x.recordBits > 8 || x.groupBits < 1 || x.groupBits > 32) {
            throw new IOException("the first block of the XFS file system is damaged");
        }
        return x;
    }

    static int big(byte[] b, int at) {
        return Integer.reverseBytes(Bytes.i32(b, at));
    }

    static long big64(byte[] b, int at) {
        return Long.reverseBytes(Bytes.i64(b, at));
    }

    static int big16(byte[] b, int at) {
        return Bytes.u8(b, at) << 8 | Bytes.u8(b, at + 1);
    }

    /** New file systems count nanoseconds from 1901, older ones keep seconds and nanoseconds. */
    private static double time(long raw, boolean counted) {
        return counted ? Math.floorDiv(raw, 1_000_000_000L) - 2_147_483_648.0 + Math.floorMod(raw, 1_000_000_000L) / 1e9 : (int) (raw >> 32) + (int) raw / 1e9;
    }

    @Override
    public String type() {
        return "XFS";
    }

    @Override
    public double made() throws IOException {
        byte[] r = record(root);
        return r == null || r[4] < 3 ? 0 : created(r);         // the first folder is made together with the file system
    }

    private static double created(byte[] r) {
        return time(big64(r, 144), (r[127] & 8) != 0);
    }

    @Override
    public long size() {
        return big64(s, 8) * block;
    }

    @Override
    public long free() {
        return big64(s, 144) * block;
    }

    @Override
    public Version expected(Node n) {
        List<Version> h = settled ? history.get(n.key()) : null;
        return h == null ? null : h.get(h.size() - 1);
    }

    // ---------------------------------------------------------------- file records

    private long place(long blockNumber) {
        return ((blockNumber >>> groupBits) * groupBlocks + (blockNumber & (1L << groupBits) - 1)) * block;
    }

    private byte[] record(long number) throws IOException {
        if (number <= 0 || number >>> groupBits + recordBits >= groups) {
            return null;
        }
        byte[] r = new byte[recordSize];
        long at = place(number >>> recordBits) + (number & (1L << recordBits) - 1) * recordSize;
        return disk.read(at, r, recordSize) == recordSize && r[0] == 'I' && r[1] == 'N' ? r : null;
    }

    private Node node(long number, byte[] r, String folder, String name) {
        boolean full = r[4] >= 3;
        boolean counted = full && (r[127] & 8) != 0;
        return new Node(number, folder, name, big16(r, 2), r[4] == 1 ? big16(r, 6) : big(r, 16), big(r, 92) & 0xFFFFFFFFL, big64(r, 56),
                time(big64(r, 32), counted), time(big64(r, 40), counted), time(big64(r, 48), counted), full ? time(big64(r, 144), counted) : 0, 0, full ? big64(r, 112) : 0);
    }

    /** The part of the record that holds the places of the content, or the content itself. */
    private byte[] fork(byte[] r) {
        int from = r[4] >= 3 ? 176 : 100;
        int length = Bytes.u8(r, 82) * 8;
        return Arrays.copyOfRange(r, from, length == 0 || from + length > r.length ? r.length : from + length);
    }

    private long extents(byte[] r) {
        return r[4] >= 3 && (r[127] & 16) != 0 ? big64(r, 24) : big(r, 76) & 0xFFFFFFFFL;
    }

    /** Places of the content: first block in the file, first block on the disk (-1: only zeros), number of blocks. */
    private List<long[]> places(byte[] r) throws IOException {
        byte[] f = fork(r);
        List<long[]> out = new ArrayList<>();
        if (r[5] == 2) {
            list(f, 0, (int) Math.min(extents(r), f.length / 16), out);
        } else if (r[5] == 3) {
            int n = big16(f, 2);
            int most = (f.length - 4) / 16;
            for (int i = 0; i < Math.min(n, most); i++) {
                tree(big64(f, 4 + most * 8 + i * 8), big16(f, 0) - 1, out);
            }
        }
        return out;
    }

    private static void list(byte[] b, int at, int n, List<long[]> out) {
        for (int i = 0; i < n; i++, at += 16) {
            long high = big64(b, at);
            long low = big64(b, at + 8);
            out.add(new long[]{(high & Long.MAX_VALUE) >>> 9, high < 0 ? -1 : (high & 511) << 43 | low >>> 21, low & 0x1FFFFF});
        }
    }

    private void tree(long number, int level, List<long[]> out) throws IOException {
        byte[] b = new byte[block];
        if (level < 0 || level > 8 || out.size() > 4_000_000 || disk.read(place(number), b, block) < block || !Bytes.is(b, 0, v5 ? "BMA3" : "BMAP")) {
            throw new IOException("a list of places is damaged");
        }
        int head = v5 ? 72 : 24;
        int most = (block - head) / 16;
        int n = Math.min(big16(b, 6), most);
        if (big16(b, 4) == 0) {
            list(b, head, n, out);
            return;
        }
        for (int i = 0; i < n; i++) {
            tree(big64(b, head + most * 8 + i * 8), level - 1, out);
        }
    }

    private ByteSource content(byte[] r) throws IOException {
        long size = big64(r, 56);
        if (r[5] == 1) {
            byte[] f = fork(r);
            return ByteSource.of(Arrays.copyOf(f, (int) Math.min(f.length, size)));
        }
        List<Piece> pieces = new ArrayList<>();
        for (long[] p : places(r)) {
            pieces.add(new Piece(p[0] * block, p[2] * block, p[1] < 0 ? -1 : place(p[1]), null));
        }
        return pieces(disk, pieces, size);
    }

    @Override
    public ByteSource content(Node n) throws IOException {
        byte[] r = record(n.key());
        if (r == null) {
            throw new IOException(n.path() + " has no file record");
        }
        ByteSource c = content(r);
        if (n.isLink() && r[5] != 1 && v5) {
            byte[] b = c.readAll(block);
            List<long[]> p = places(r);
            byte[] all = new byte[block];
            if (p.isEmpty() || disk.read(place(p.get(0)[1]), all, block) < block || !Bytes.is(all, 0, "XSLM")) {
                return ByteSource.of(b);
            }
            return ByteSource.of(Arrays.copyOfRange(all, 56, 56 + (int) Math.min(block - 56, n.size())));
        }
        return c;
    }

    // ---------------------------------------------------------------- folders

    private interface Name {
        void name(String name, long number) throws IOException;
    }

    @Override
    public void walk(Visitor v, BooleanSupplier cancelled) throws IOException {
        Deque<Object[]> waiting = new ArrayDeque<>();
        Set<Long> seen = new HashSet<>();
        waiting.add(new Object[]{root, "/"});
        while (!waiting.isEmpty() && !cancelled.getAsBoolean()) {
            Object[] w = waiting.poll();
            String path = (String) w[1];
            byte[] folder = record((Long) w[0]);
            if (folder == null || !seen.add((Long) w[0]) || path.length() > 8192) {
                continue;
            }
            try {
                names(folder, (name, number) -> {
                    byte[] r = record(number);
                    if (r == null || big16(r, 2) == 0) {
                        problem("Some files are named in a folder but have no file record.");
                        return;
                    }
                    Node n = node(number, r, path, name);
                    v.node(n);
                    if (n.isFolder()) {
                        waiting.add(new Object[]{number, path + name + "/"});
                    }
                });
            } catch (IOException | IndexOutOfBoundsException e) {
                problem("The folder " + path + " could not be read completely.");
            }
        }
    }

    private void names(byte[] r, Name out) throws IOException {
        if (r[5] == 1) {
            byte[] f = fork(r);
            int wide = f[1] != 0 ? 8 : 4;
            int n = wide == 8 ? Bytes.u8(f, 1) : Bytes.u8(f, 0);
            int at = 2 + wide;
            for (int i = 0; i < n; i++) {
                int length = Bytes.u8(f, at);
                int number = at + 3 + length + (types ? 1 : 0);
                out.name(text(f, at + 3, length), wide == 8 ? big64(f, number) : big(f, number) & 0xFFFFFFFFL);
                at = number + wide;
            }
            return;
        }
        long size = big64(r, 56);
        if (size > MAX_FOLDER) {
            throw new IOException("a folder is too large");
        }
        ByteSource c = content(r);
        byte[] b = new byte[folderBlock];
        for (long at = 0; at < size; at += folderBlock) {
            if (c.read(at, b, folderBlock) < folderBlock) {
                break;
            }
            boolean only = Bytes.is(b, 0, "XDB3") || Bytes.is(b, 0, "XD2B");
            if (!only && !Bytes.is(b, 0, "XDD3") && !Bytes.is(b, 0, "XD2D")) {
                if (!Bytes.isZero(b, 0, 64)) {
                    problem("A folder is damaged.");
                }
                continue;
            }
            int end = only ? folderBlock - 8 - big(b, folderBlock - 8) * 8 : folderBlock;
            for (int p = v5 ? 64 : 16; p + 12 <= end; ) {
                if (big16(b, p) == 0xFFFF) {
                    p += Math.max(8, big16(b, p + 2));
                    continue;
                }
                int length = Bytes.u8(b, p + 8);
                if (length == 0) {
                    break;
                }
                String name = text(b, p + 9, length);
                if (!name.equals(".") && !name.equals("..")) {
                    out.name(name, big64(b, p));
                }
                p += 8 + 1 + length + (types ? 1 : 0) + 2 + 7 & ~7;
            }
        }
    }

    private static String text(byte[] b, int at, int length) {
        return new String(b, at, length, StandardCharsets.UTF_8);
    }

    // ---------------------------------------------------------------- the log

    private record Entry(long order, long at, int length, int operations, int heads) {
    }

    @Override
    public void past(BooleanSupplier cancelled) throws IOException {
        long start = big64(s, 48);
        long length = (big(s, 96) & 0xFFFFFFFFL) * block;
        if (start == 0 || !v5) {
            problem(start == 0 ? "Its log is on another disk." : "It has the old format without creation dates.");
            return;
        }
        if (length < SECTOR || length > MAX_LOG * 2) {
            return;
        }
        long log = place(start);
        List<Entry> entries = new ArrayList<>();
        byte[] piece = new byte[1 << 20];
        for (long p = 0; p < length && !cancelled.getAsBoolean(); p += piece.length) {
            int n = disk.read(log + p, piece, (int) Math.min(piece.length, length - p));
            for (int i = 0; i + SECTOR <= n; i += SECTOR) {
                if (big(piece, i) == RECORD && Arrays.equals(piece, i + 304, i + 320, s, 32, 48)) {
                    int size = big(piece, i + 320);
                    int heads = (big(piece, i + 8) & 2) != 0 && size > 32768 ? (size + 32767) / 32768 : 1;
                    int body = big(piece, i + 12);
                    if (body >= 0 && body <= 1 << 20 && heads <= 32) {
                        entries.add(new Entry(big64(piece, i + 16), p + i, body, big(piece, i + 40), heads));
                    }
                }
            }
        }
        entries.sort(java.util.Comparator.comparingLong(Entry::order));
        Map<Integer, List<byte[]>> open = new HashMap<>();     // the regions of a transaction that belong together
        for (Entry e : entries) {
            if (cancelled.getAsBoolean()) {
                return;
            }
            settled = false;
            byte[] heads = round(log, length, e.at, e.heads * SECTOR);
            byte[] body = round(log, length, e.at + (long) e.heads * SECTOR, e.length + SECTOR - 1 & -SECTOR);
            int cycle = big(heads, 4);
            boolean whole = true;
            for (int i = 0; i * SECTOR < body.length; i++) {
                // The first four bytes of each sector are kept in the head, because the sector holds the round number there.
                int head = i / 64;
                int saved = head * SECTOR + (head == 0 ? 44 : 4) + i % 64 * 4;
                whole &= saved + 4 <= heads.length && Math.abs(big(body, i * SECTOR) - cycle) <= 1;
                if (whole) {
                    System.arraycopy(heads, saved, body, i * SECTOR, 4);
                }
            }
            if (whole) {
                operations(e, body, open);
            } else {
                open.clear();
            }
        }
        sortPast();
    }

    private byte[] round(long log, long length, long at, int n) throws IOException {
        byte[] b = new byte[n];
        long from = at % length;
        int first = (int) Math.min(n, length - from);
        disk.read(log + from, b, first);
        if (first < n) {
            byte[] rest = new byte[n - first];
            disk.read(log, rest, rest.length);
            System.arraycopy(rest, 0, b, first, rest.length);
        }
        return b;
    }

    private void operations(Entry e, byte[] b, Map<Integer, List<byte[]>> open) {
        int at = 0;
        for (int k = 0; k < e.operations && at + 12 <= e.length; k++) {
            int transaction = big(b, at);
            int length = big(b, at + 4);
            int flags = b[at + 9];
            at += 12;
            if (length < 0 || at + length > b.length) {
                return;
            }
            settled = (flags & 32) != 0;                       // the last thing Linux writes when it closes the file system
            if ((flags & 1) != 0) {
                open.remove(transaction);
            }
            // The last region, the one before it, and whether the last one still goes on in the next record.
            List<byte[]> last = open.computeIfAbsent(transaction, t -> new ArrayList<>(List.of(new byte[0], new byte[0], new byte[1])));
            byte[] region = Arrays.copyOfRange(b, at, at + length);
            at += length;
            if ((flags & 8) != 0 || last.get(2)[0] != 0) {
                byte[] joined = Arrays.copyOf(last.get(0), last.get(0).length + length);
                System.arraycopy(region, 0, joined, joined.length - length, length);
                region = joined;
            } else if (length > 0) {
                last.set(1, last.get(0));
            }
            if (region.length > 0) {
                last.set(0, region);
            }
            last.get(2)[0] = (byte) ((flags & 4) != 0 ? 1 : 0);
            if ((flags & 4) == 0 && region.length >= 160) {
                file(e.order, last.get(1), region);
            }
            if ((flags & 2) != 0) {
                open.remove(transaction);
            }
        }
    }

    /** A copy of a file record, announced by the region before it. */
    private void file(long order, byte[] head, byte[] r) {
        if (head.length < 32 || Bytes.u16(head, 0) != 0x123B || Bytes.u16(r, 0) != 0x494E || r[4] < 3) {
            return;
        }
        long number = Bytes.i64(head, 16);
        if (number != Bytes.i64(r, 152) || Bytes.u16(r, 2) == 0) {
            number = Bytes.i64(head, 12);                      // older systems leave out four bytes
            if (number != Bytes.i64(r, 152) || Bytes.u16(r, 2) == 0) {
                return;
            }
        }
        boolean counted = (Bytes.i64(r, 120) & 8) != 0;
        remember(number, new Version(order, 0, Bytes.u16(r, 2), Bytes.i32(r, 16), Bytes.u32(r, 92), Bytes.i64(r, 56),
                logged(r, 40, counted), logged(r, 48, counted), logged(r, 144, counted)));
    }

    private static double logged(byte[] r, int at, boolean counted) {
        return time(counted ? Bytes.i64(r, at) : (long) Bytes.i32(r, at) << 32 | Bytes.u32(r, at + 4), counted);
    }
}
