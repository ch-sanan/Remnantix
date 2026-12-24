package org.remnantix.testdata;

import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Writes a small but complete NTFS volume, so that tests run on what Autopsy's own engine reads from a disk.
 * Windows cannot format an image file without administrator rights.
 */
public final class NtfsDisk {

    public static final int CLUSTER = 4096;
    public static final int RECORD = 1024;
    public static final int CREATE = 0x100;
    public static final int EXTEND = 0x2;
    public static final int DELETE = 0x200;
    public static final int RENAME_OLD = 0x1000;
    public static final int RENAME_NEW = 0x2000;
    public static final int BASIC_INFO = 0x8000;
    public static final int CLOSE = 0x80000000;

    private static final long EPOCH = 11644473600L;
    private static final int MFT_AT = 4;

    /** One file or folder. */
    public static final class Node {
        final int ino;
        final int seq;
        final String name;
        final Node parent;
        final boolean dir;
        long[] si;
        long[] fn;
        byte[] data = new byte[0];
        boolean deleted;
        final Map<String, Node> children = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        final Map<String, byte[]> streams = new LinkedHashMap<>();
        long sparseFront;

        Node(int ino, int seq, String name, Node parent, boolean dir, long[] times) {
            this.ino = ino;
            this.seq = seq;
            this.name = name;
            this.parent = parent;
            this.dir = dir;
            this.si = times;
            this.fn = times;
        }

        public int record() {
            return ino;
        }

        long ref() {
            return ino | (long) seq << 48;
        }
    }

    private final double created;
    private final Map<Integer, Node> nodes = new TreeMap<>();
    private final Node root;
    private final Node extend;
    private int nextIno = 64;
    private final java.io.ByteArrayOutputStream usn = new java.io.ByteArrayOutputStream();
    private long usnStart = 8 * 4096;
    private double journalCreated;
    private long lowestUsn;
    private boolean journal = true;

    public NtfsDisk(double created) {
        this.created = created;
        this.journalCreated = created;
        long[] t = times(created, created, created, created);
        root = new Node(5, 5, ".", null, true, t);
        nodes.put(5, root);
        extend = system(11, "$Extend", true, t);
    }

    private Node system(int ino, String name, boolean dir, long[] t) {
        Node n = new Node(ino, ino == 0 ? 1 : ino, name, root, dir, t);
        nodes.put(ino, n);
        root.children.put(name, n);
        return n;
    }

    public static long ticks(double unix) {
        return Math.round((unix + EPOCH) * 1e7);
    }

    public static long[] times(double created, double modified, double changed, double accessed) {
        return new long[]{ticks(created), ticks(modified), ticks(changed), ticks(accessed)};
    }

    // ---------------------------------------------------------------- content

    public Node mkdir(String path) {
        Node at = root;
        for (String part : path.split("/")) {
            if (part.isEmpty()) {
                continue;
            }
            Node next = at.children.get(part);
            if (next == null) {
                double t = created + 5.5;
                next = new Node(nextIno++, 1, part, at, true, times(t, t, t, t));
                nodes.put(next.ino, next);
                at.children.put(part, next);
            }
            at = next;
        }
        return at;
    }

    public Node file(String path, byte[] data) {
        double t = created + 1000 + nextIno * 61.1234567;
        return file(path, data, times(t, t, t, t), null);
    }

    /** si: the visible times; fn: the kernel's times (null: the same). */
    public Node file(String path, byte[] data, long[] si, long[] fn) {
        int cut = path.lastIndexOf('/');
        Node folder = mkdir(path.substring(0, cut));
        Node n = new Node(nextIno++, 1, path.substring(cut + 1), folder, false, si);
        n.fn = fn == null ? si : fn;
        n.data = data;
        nodes.put(n.ino, n);
        folder.children.put(n.name, n);
        return n;
    }

    public Node find(String path) {
        Node at = root;
        for (String part : path.split("/")) {
            if (!part.isEmpty()) {
                at = at.children.get(part);
            }
        }
        return at;
    }

    /** Leaves the MFT record behind as Windows does; the name disappears from the folder. */
    public void delete(String path) {
        find(path).deleted = true;
    }

    public double creationTime(Node n) {
        return n.fn[0] / 1e7 - EPOCH;
    }

    public void noJournal() {
        journal = false;
    }

    public void journalRestarted(double when, long firstUsn) {
        journalCreated = when;
        lowestUsn = firstUsn;
    }

    /** The file attributes written into the next change-journal records; 0x20 is a normal file. */
    public int attributes = 0x20;

    /** Appends a change-journal record. */
    public void usn(Node n, int reason, double when) {
        usn(n.ino, n.seq, n.parent, n.name, reason, when, 2);
    }

    public void usn(int ino, int seq, Node parent, String name, int reason, double when, int version) {
        byte[] raw = name.getBytes(StandardCharsets.UTF_16LE);
        int head = version == 2 ? 60 : 76;
        int length = head + raw.length + 7 & ~7;
        int room = CLUSTER - usn.size() % CLUSTER;
        if (length > room) {
            usn.writeBytes(new byte[room]);
        }
        ByteBuffer b = le(length);
        b.putInt(length).putShort((short) version).putShort((short) 0);
        b.putLong(ino | (long) seq << 48);
        if (version == 3) {
            b.putLong(0);
        }
        b.putLong(parent.ref());
        if (version == 3) {
            b.putLong(0);
        }
        b.putLong(usnStart + usn.size()).putLong(ticks(when)).putInt(reason).putInt(0).putInt(0).putInt(attributes);
        b.putShort((short) raw.length).putShort((short) head).put(raw);
        usn.writeBytes(b.array());
    }

    // ---------------------------------------------------------------- volume

    private RandomAccessFile out;
    private long nextCluster;
    private final List<long[]> used = new ArrayList<>();

    private long allocate(long clusters) {
        long at = nextCluster;
        used.add(new long[]{at, clusters});
        nextCluster += clusters;
        return at;
    }

    private void put(long cluster, byte[] data) throws IOException {
        out.seek(cluster * CLUSTER);
        out.write(data);
    }

    /** Writes data in two fragments when it is large enough; returns {length, first cluster} pairs. */
    private List<long[]> store(byte[] data) throws IOException {
        int need = Math.max(1, (data.length + CLUSTER - 1) / CLUSTER);
        List<long[]> runs = new ArrayList<>();
        int pos = 0;
        for (int size : need > 1 ? new int[]{need / 2, need - need / 2} : new int[]{need}) {
            long at = allocate(size);
            put(at, Arrays.copyOfRange(data, pos * CLUSTER, Math.min(data.length, (pos + size) * CLUSTER)));
            runs.add(new long[]{size, at});
            pos += size;
            nextCluster += 3;
        }
        return runs;
    }

    public Path write(Path target) throws IOException {
        Files.deleteIfExists(target);
        long[] t = times(created, created, created, created);
        Node journalNode = null;
        if (journal) {
            journalNode = new Node(nextIno++, 1, "$UsnJrnl", extend, false, t);
            nodes.put(journalNode.ino, journalNode);
            extend.children.put(journalNode.name, journalNode);
            journalNode.streams.put("$J", usn.toByteArray());
            journalNode.streams.put("$Max", le(32).putLong(32 << 20).putLong(8 << 20).putLong(ticks(journalCreated))
                    .putLong(lowestUsn).array());
            journalNode.sparseFront = usnStart;
        }
        int records = nextIno + 15 & ~15;
        int mftClusters = records * RECORD / CLUSTER;
        try (RandomAccessFile file = new RandomAccessFile(target.toFile(), "rw")) {
            out = file;
            used.add(new long[]{0, 2});                                          // $Boot
            int firstPart = Math.max(4, mftClusters / 2);                        // the MFT lies in two fragments
            List<long[]> mftRuns = new ArrayList<>();
            mftRuns.add(new long[]{firstPart, MFT_AT});
            mftRuns.add(new long[]{mftClusters - firstPart, MFT_AT + firstPart + 4});
            mftRuns.forEach(r -> used.add(new long[]{r[1], r[0]}));
            nextCluster = MFT_AT + mftClusters + 8;
            Map<Integer, byte[]> table = new TreeMap<>();
            long mirror = allocate(1);
            long log = allocate(16);
            byte[] logFile = new byte[16 * CLUSTER];
            Arrays.fill(logFile, (byte) 0xFF);
            put(log, logFile);
            byte[] upcase = new byte[131072];
            for (int c = 0; c < 65536; c++) {
                char u = Character.toUpperCase((char) c);
                upcase[2 * c] = (byte) u;
                upcase[2 * c + 1] = (byte) (u >> 8);
            }
            List<long[]> upcaseRuns = store(upcase);
            long[] st = t;
            table.put(0, system(0, "$MFT", false, t, st, List.of(nonresident(0x80, "", mftRuns, (long) records * RECORD, 0),
                    resident(0xB0, "", ones(records)))));
            table.put(1, system(1, "$MFTMirr", false, t, st, List.of(nonresident(0x80, "", List.of(new long[]{1, mirror}), CLUSTER, 0))));
            table.put(2, system(2, "$LogFile", false, t, st, List.of(nonresident(0x80, "", List.of(new long[]{16, log}), logFile.length, 0))));
            table.put(3, system(3, "$Volume", false, t, st, List.of(resident(0x60, "", "TESTVOL".getBytes(StandardCharsets.UTF_16LE)),
                    resident(0x70, "", le(12).putLong(0).put((byte) 3).put((byte) 1).putShort((short) 0).array()), resident(0x80, "", new byte[0]))));
            table.put(4, system(4, "$AttrDef", false, t, st, List.of(resident(0x80, "", new byte[160]))));
            table.put(7, system(7, "$Boot", false, t, st, List.of(nonresident(0x80, "", List.of(new long[]{2, 0}), 8192, 0))));
            table.put(8, system(8, "$BadClus", false, t, st, List.of(resident(0x80, "", new byte[0]))));
            table.put(9, system(9, "$Secure", false, t, st, List.of(resident(0x80, "$SDS", new byte[0]))));
            table.put(10, system(10, "$UpCase", false, t, st, List.of(nonresident(0x80, "", upcaseRuns, upcase.length, 0))));
            Node bitmapNode = new Node(6, 6, "$Bitmap", root, false, t);
            root.children.put(bitmapNode.name, bitmapNode);
            for (Node n : List.copyOf(nodes.values())) {
                if (n.ino > 10 && !n.dir) {
                    table.put(n.ino, fileRecord(n));
                }
            }
            for (Node n : List.copyOf(nodes.values())) {
                if (n.dir) {
                    table.put(n.ino, folderRecord(n));
                }
            }
            long clusters = nextCluster + 64;
            byte[] bitmap = new byte[(int) (clusters + 7) / 8 + 7 & ~7];
            long bitmapAt = allocate((bitmap.length + CLUSTER - 1) / CLUSTER);
            for (long[] u : used) {
                for (long c = u[0]; c < u[0] + u[1]; c++) {
                    bitmap[(int) (c >> 3)] |= (byte) (1 << (c & 7));
                }
            }
            put(bitmapAt, bitmap);
            table.put(6, record(6, 6, 1, List.of(standard(t, 6), name(bitmapNode, 3),
                    nonresident(0x80, "", List.of(new long[]{(bitmap.length + CLUSTER - 1) / CLUSTER, bitmapAt}), bitmap.length, 0))));
            long firstBytes = (long) firstPart * CLUSTER;
            for (int i = 0; i < records; i++) {
                byte[] rec = table.getOrDefault(i, null);
                if (rec == null) {
                    rec = record(i, 1, 0, List.of());
                }
                long pos = (long) i * RECORD;
                file.seek(pos < firstBytes ? (long) MFT_AT * CLUSTER + pos : (MFT_AT + firstPart + 4L) * CLUSTER + pos - firstBytes);
                file.write(rec);
                if (i < 4) {
                    file.seek(mirror * CLUSTER + pos);
                    file.write(rec);
                }
            }
            ByteBuffer boot = le(512);
            boot.put(new byte[]{(byte) 0xEB, 0x52, (byte) 0x90}).put("NTFS    ".getBytes(StandardCharsets.US_ASCII));
            boot.putShort(11, (short) 512).put(13, (byte) 8).put(21, (byte) 0xF8).putShort(24, (short) 63).putShort(26, (short) 255);
            boot.putInt(0x24, 0x00800080).putLong(0x28, clusters * 8 - 1).putLong(0x30, MFT_AT).putLong(0x38, mirror);
            boot.put(0x40, (byte) -10).put(0x44, (byte) 1).putLong(0x48, 0x1122334455667788L).putShort(510, (short) 0xAA55);
            file.seek(0);
            file.write(boot.array());
            file.setLength(clusters * CLUSTER);
        }
        return target;
    }

    private byte[] system(int ino, String name, boolean dir, long[] t, long[] fn, List<byte[]> content) {
        Node n = new Node(ino, ino == 0 ? 1 : ino, name, root, dir, t);
        n.data = new byte[0];
        root.children.put(name, n);
        List<byte[]> attrs = new ArrayList<>(List.of(standard(t, 6), name(n, 3)));
        attrs.addAll(content);
        return record(ino, n.seq, 1, attrs);
    }

    private byte[] fileRecord(Node n) throws IOException {
        List<byte[]> attrs = new ArrayList<>(List.of(standard(n.si, 0x20), name(n, n.name.startsWith("$") ? 3 : 1)));
        if (n.streams.isEmpty()) {
            attrs.add(n.data.length < 400 ? resident(0x80, "", n.data) : nonresident(0x80, "", store(n.data), n.data.length, 0));
        }
        for (Map.Entry<String, byte[]> s : n.streams.entrySet()) {
            byte[] d = s.getValue();
            attrs.add(d.length < 400 && !s.getKey().equals("$J") ? resident(0x80, s.getKey(), d)
                    : nonresident(0x80, s.getKey(), store(d), d.length, s.getKey().equals("$J") ? n.sparseFront : 0));
        }
        return record(n.ino, n.deleted ? n.seq + 1 : n.seq, n.deleted ? 0 : 1, attrs);
    }

    private byte[] folderRecord(Node n) throws IOException {
        List<byte[]> attrs = new ArrayList<>(List.of(standard(n.si, n == root ? 6 : 0x10), name(n, n.name.startsWith("$") || n == root ? 3 : 1)));
        List<byte[]> entries = new ArrayList<>();
        int total = 0;
        for (Node c : n.children.values()) {
            if (!c.deleted) {
                byte[] e = entry(c.ref(), fileName(c, c.name.startsWith("$") ? 3 : 1), -1, false);
                entries.add(e);
                total += e.length;
            }
        }
        boolean small = total < 400;
        java.io.ByteArrayOutputStream node = new java.io.ByteArrayOutputStream();
        if (small) {
            entries.forEach(node::writeBytes);
        }
        node.writeBytes(entry(0, new byte[0], small ? -1 : 0, true));
        byte[] body = node.toByteArray();
        ByteBuffer r = le(32 + body.length);
        r.putInt(0x30).putInt(1).putInt(CLUSTER).putInt(1).putInt(16).putInt(16 + body.length).putInt(16 + body.length)
                .putInt(small ? 0 : 1).put(body);
        attrs.add(resident(0x90, "$I30", r.array()));
        if (!small) {
            List<byte[]> blocks = new ArrayList<>();
            java.io.ByteArrayOutputStream block = new java.io.ByteArrayOutputStream();
            for (byte[] e : entries) {
                if (block.size() + e.length + 16 > CLUSTER - 64) {
                    blocks.add(indexBlock(blocks.size(), block.toByteArray()));
                    block.reset();
                }
                block.writeBytes(e);
            }
            blocks.add(indexBlock(blocks.size(), block.toByteArray()));
            byte[] all = new byte[blocks.size() * CLUSTER];
            for (int i = 0; i < blocks.size(); i++) {
                System.arraycopy(blocks.get(i), 0, all, i * CLUSTER, CLUSTER);
            }
            attrs.add(nonresident(0xA0, "$I30", store(all), all.length, 0));
            attrs.add(resident(0xB0, "$I30", ones(blocks.size())));
        }
        return record(n.ino, n.seq, 3, attrs);
    }

    private static byte[] ones(int bits) {
        byte[] b = new byte[(bits + 63) / 64 * 8];
        for (int i = 0; i < bits; i++) {
            b[i >> 3] |= (byte) (1 << (i & 7));
        }
        return b.length > 400 ? Arrays.copyOf(b, 400) : b;
    }

    private static byte[] indexBlock(int number, byte[] entries) {
        ByteBuffer b = le(CLUSTER);
        byte[] end = entry(0, new byte[0], -1, true);
        b.put("INDX".getBytes(StandardCharsets.US_ASCII)).putShort((short) 40).putShort((short) 9).putLong(0).putLong(number);
        b.putInt(40).putInt(40 + entries.length + end.length).putInt(CLUSTER - 24).putInt(0);
        b.position(64);
        b.put(entries).put(end);
        return protect(b, 40);
    }

    private static byte[] entry(long ref, byte[] key, long child, boolean last) {
        int length = (16 + key.length + 7 & ~7) + (child >= 0 ? 8 : 0);
        ByteBuffer b = le(length);
        b.putLong(ref).putShort((short) length).putShort((short) key.length).putInt((child >= 0 ? 1 : 0) | (last ? 2 : 0)).put(key);
        if (child >= 0) {
            b.putLong(length - 8, child);
        }
        return b.array();
    }

    private static byte[] standard(long[] t, int attributes) {
        return resident(0x10, "", le(72).putLong(t[0]).putLong(t[1]).putLong(t[2]).putLong(t[3]).putInt(attributes).array());
    }

    private static byte[] name(Node n, int space) {
        return resident(0x30, "", fileName(n, space));
    }

    private static byte[] fileName(Node n, int space) {
        byte[] raw = n.name.getBytes(StandardCharsets.UTF_16LE);
        ByteBuffer b = le(66 + raw.length);
        b.putLong(n.parent == null ? n.ref() : n.parent.ref());
        for (long v : n.fn) {
            b.putLong(v);
        }
        b.putLong(n.data.length + 7L & ~7).putLong(n.data.length).putInt(n.dir ? 0x10000020 : 0x20).putInt(0);
        return b.put((byte) (raw.length / 2)).put((byte) space).put(raw).array();
    }

    private static byte[] resident(int type, String name, byte[] content) {
        byte[] n = name.getBytes(StandardCharsets.UTF_16LE);
        int start = 24 + (n.length + 7 & ~7);
        ByteBuffer b = le(start + content.length + 7 & ~7);
        b.putInt(type).putInt(b.capacity()).put((byte) 0).put((byte) name.length()).putShort((short) 24).putShort((short) 0).putShort((short) 0);
        b.putInt(content.length).putShort((short) start).putShort((short) 0).put(n);
        b.position(start);
        return b.put(content).array();
    }

    private static byte[] nonresident(int type, String name, List<long[]> runs, long size, long sparseFront) {
        byte[] n = name.getBytes(StandardCharsets.UTF_16LE);
        java.io.ByteArrayOutputStream map = new java.io.ByteArrayOutputStream();
        long clusters = sparseFront / CLUSTER;
        long stored = 0;
        long last = 0;
        if (sparseFront > 0) {
            byte[] c = number(clusters, false);
            map.write(c.length);
            map.writeBytes(c);
        }
        for (long[] r : runs) {
            byte[] c = number(r[0], false);
            byte[] d = number(r[1] - last, true);
            map.write(d.length << 4 | c.length);
            map.writeBytes(c);
            map.writeBytes(d);
            last = r[1];
            stored += r[0];
        }
        map.write(0);
        clusters += stored;
        int start = (sparseFront > 0 ? 72 : 64) + (n.length + 7 & ~7);
        ByteBuffer b = le(start + map.size() + 7 & ~7);
        b.putInt(type).putInt(b.capacity()).put((byte) 1).put((byte) name.length()).putShort((short) (sparseFront > 0 ? 72 : 64));
        b.putShort((short) (sparseFront > 0 ? 0x8000 : 0)).putShort((short) 0).putLong(0).putLong(clusters - 1).putShort((short) start);
        b.putShort((short) 0).putInt(0).putLong(clusters * CLUSTER).putLong(sparseFront + size).putLong(sparseFront + size);
        if (sparseFront > 0) {
            b.putLong(stored * CLUSTER);
        }
        b.put(n);
        b.position(start);
        return b.put(map.toByteArray()).array();
    }

    private static byte[] number(long v, boolean signed) {
        int n = 1;
        while (n < 8 && (signed ? v >> 8 * n - 1 != 0 && v >> 8 * n - 1 != -1 : v >>> 8 * n != 0)) {
            n++;
        }
        byte[] b = new byte[n];
        for (int i = 0; i < n; i++) {
            b[i] = (byte) (v >> 8 * i);
        }
        return b;
    }

    private static byte[] record(int ino, int seq, int flags, List<byte[]> attributes) {
        ByteBuffer b = le(RECORD);
        int size = 8;
        short id = 0;
        for (byte[] a : attributes) {
            ByteBuffer.wrap(a).order(ByteOrder.LITTLE_ENDIAN).putShort(14, id++);
            size += a.length;
        }
        if (size > RECORD - 56) {
            throw new IllegalStateException("record " + ino + " overflows: " + size);
        }
        b.put("FILE".getBytes(StandardCharsets.US_ASCII)).putShort((short) 48).putShort((short) 3).putLong(0);
        b.putShort((short) seq).putShort((short) (flags == 0 ? 0 : 1)).putShort((short) 56).putShort((short) flags);
        b.putInt(56 + size).putInt(RECORD).putLong(0).putShort(id).putShort((short) 0).putInt(ino);
        b.position(56);
        attributes.forEach(b::put);
        b.putInt(0xFFFFFFFF);
        return protect(b, 48);
    }

    /** The update-sequence protection of every NTFS record. */
    static byte[] protect(ByteBuffer b, int at) {
        b.putShort(at, (short) 0x0101);
        for (int k = 1; k <= b.capacity() / 512; k++) {
            b.putShort(at + 2 * k, b.getShort(512 * k - 2));
            b.putShort(512 * k - 2, (short) 0x0101);
        }
        return b.array();
    }

    private static ByteBuffer le(int size) {
        return ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN);
    }
}
