package org.remnantix.parse;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.BooleanSupplier;
import java.util.zip.CRC32C;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;
import org.remnantix.core.ByteSource;
import org.remnantix.core.Bytes;
import org.remnantix.parse.ExtJournal.Version;

/**
 * Reads Btrfs, the file system of Fedora and openSUSE. It never overwrites: every change goes to a new place, together
 * with the number of the transaction. So older copies of file records stay on the disk until their place is needed.
 */
public final class Btrfs extends OwnDisk {

    private static final long SUPER = 65536;
    private static final int INODE = 1;
    private static final int NAME = 12;
    private static final int LONG_NAME = 13;
    private static final int DIR_ITEM = 84;
    private static final int EXTENT = 108;
    private static final int ROOT = 132;
    private static final int PARENT_ROOT = 144;
    private static final int CHUNK = 228;
    private static final long FIRST = 256;
    private static final long LAST = -256;                     // as a number without sign
    private static final int HEAD = 101;
    private static final long MAX_PAST = 2L << 30;
    private static final int MAX_COPIES = 2_000_000;

    /** Key of an entry in a tree. */
    private record Key(long id, int type, long offset) {
        int compare(long i, int t, long o) {
            int c = Long.compareUnsigned(id, i);
            c = c != 0 ? c : Integer.compare(type, t);
            return c != 0 ? c : Long.compareUnsigned(offset, o);
        }
    }

    private interface Item {
        void item(long id, int type, long offset, byte[] b, int at, int length) throws IOException;
    }

    /** @param twin where the second copy is, -1 when there is none */
    private record Chunk(long logical, long length, long physical, long twin, long type) {
    }

    /** A tree of files: the main one, a subvolume, or a snapshot. */
    private static final class Volume {
        long id;
        long tree;
        long made;                                             // transaction
        boolean fixed;
        String uuid;
        String origin;
        long parent;
        long folder;
        String name = "";
        String path = "/";
        Volume of;                                             // the subvolume this is a snapshot of
        int number;
        byte[] root;                                           // the record of the subvolume's own top folder (inode 256)
    }

    private final ByteSource disk;
    private final byte[] s;
    private final int nodeSize;
    private final int sector;
    private final TreeMap<Long, Chunk> chunks = new TreeMap<>(Long::compareUnsigned);
    private final Map<Long, Volume> volumes = new LinkedHashMap<>();
    private final Map<Long, Version> firm = new HashMap<>();
    /** Records that differ between the two copies that Btrfs keeps of its file table. */
    private final Map<Long, Version> twins = new HashMap<>();
    private final Map<Long, byte[]> nodes = new LinkedHashMap<>(512, 0.75f, true) {
        private static final long serialVersionUID = 1L;

        @Override
        protected boolean removeEldestEntry(Map.Entry<Long, byte[]> e) {
            return size() > 256;
        }
    };
    private double made;

    private Btrfs(ByteSource disk, byte[] s) {
        this.disk = disk;
        this.s = s;
        sector = Bytes.i32(s, 144);
        nodeSize = Bytes.i32(s, 148);
    }

    static Btrfs find(ByteSource disk) throws IOException {
        byte[] s = new byte[4096];
        if (disk.read(SUPER, s, 4096) < 4096 || !Bytes.is(s, 64, "_BHRfS_M")) {
            return null;
        }
        Btrfs b = new Btrfs(disk, s);
        if (b.nodeSize < 4096 || b.nodeSize > 65536 || b.sector < 512 || b.sector > 65536) {
            throw new IOException("the first block of the Btrfs file system is damaged");
        }
        b.start();
        return b;
    }

    @Override
    public String type() {
        return "Btrfs";
    }

    @Override
    public double made() {
        return made;
    }

    @Override
    public long size() {
        return Bytes.i64(s, 112);
    }

    @Override
    public long free() {
        return Bytes.i64(s, 112) - Bytes.i64(s, 120);
    }

    @Override
    public Version expected(Node n) {
        Version twin = twins.get(n.key());
        if (twin != null && twin.order() == n.order() && !twin.sameTimes(n.version())) {
            return twin;
        }
        Version v = firm.get(n.key());
        return v != null && v.order() == n.order() ? v : null;
    }

    // ---------------------------------------------------------------- where things are

    private void start() throws IOException {
        int length = Math.min(2048, Bytes.i32(s, 160));
        for (int at = 811; at + 17 + 80 <= 811 + length; ) {
            at += 17 + chunk(Bytes.i64(s, at + 9), s, at + 17);
        }
        tree(Bytes.i64(s, 88), 0, new Key(0, 0, 0), new Key(-1, 255, -1), (id, type, offset, b, at, n) -> {
            if (type == CHUNK) {
                chunk(offset, b, at);
            }
        });
        tree(Bytes.i64(s, 80), 0, new Key(0, 0, 0), new Key(-1, 255, -1), (id, type, offset, b, at, n) -> {
            boolean files = id == 5 || Long.compareUnsigned(id, FIRST) >= 0 && Long.compareUnsigned(id, LAST) <= 0;
            if (!files || type != ROOT && type != PARENT_ROOT) {
                return;
            }
            Volume v = volumes.computeIfAbsent(id, k -> new Volume());
            v.id = id;
            if (type == ROOT) {
                v.tree = Bytes.i64(b, at + 176);
                v.fixed = (Bytes.i64(b, at + 208) & 1) != 0;
                if (n >= 351) {
                    v.uuid = hex(b, at + 247);
                    v.origin = hex(b, at + 263);
                    v.made = Bytes.i64(b, at + 303);
                }
            } else {
                v.parent = offset;
                v.folder = Bytes.i64(b, at);
                v.name = text(b, at + 18, Bytes.u16(b, at + 16));
            }
        });
        volumes.values().removeIf(v -> v.tree == 0);
        int number = 0;
        Map<String, Volume> known = new HashMap<>();
        for (Volume v : volumes.values()) {
            v.number = number++;
            known.put(v.uuid, v);
        }
        for (Volume v : volumes.values()) {
            // A snapshot that nobody can write to is only a source of older copies. Snapshots of snapshots belong to the first one.
            Volume o = v.fixed && v.origin != null ? known.get(v.origin) : null;
            for (int i = 0; o != null && o.of != null && i < 50; i++) {
                o = o.of;
            }
            v.of = o == v ? null : o;
        }
        for (Volume v : volumes.values()) {
            path(v);
        }
        Volume main = volumes.get(5L);
        if (main == null) {
            throw new IOException("the tree of files was not found");
        }
        for (Volume v : volumes.values()) {
            tree(v.tree, 0, new Key(FIRST, INODE, 0), new Key(FIRST, INODE, 0), (id, type, offset, b, at, n) -> {
                if (type == INODE && n >= 160) {
                    v.root = Arrays.copyOfRange(b, at, at + 160);
                }
            });
        }
        made = main.root == null ? 0 : time(main.root, 148);
        for (Volume v : volumes.values()) {
            if (v.root != null) {
                Version w = version(v.root, 0);
                System.err.printf("VOLT id=%d path=%s origin=%s modified=%.6f changed=%.6f created=%.6f%n", v.id, v.path, v.origin, w.modified(), w.changed(), w.created());
            }
        }
    }

    private static String hex(byte[] b, int at) {
        return Bytes.isZero(b, at, at + 16) ? null : java.util.HexFormat.of().formatHex(b, at, at + 16);
    }

    private static String text(byte[] b, int at, int length) {
        return new String(b, at, length, StandardCharsets.UTF_8);
    }

    private static double time(byte[] b, int at) {
        return Bytes.i64(b, at) + Bytes.u32(b, at + 8) / 1e9;
    }

    /** Returns the length of the entry. */
    private int chunk(long logical, byte[] b, int at) throws IOException {
        int copies = Bytes.u16(b, at + 44);
        long type = Bytes.i64(b, at + 24);
        long own = Bytes.i64(s, 201);
        if ((type & 0x1C8) != 0 && copies > 1) {
            throw new IOException("it is spread over several disks (RAID), so one disk alone cannot be read");
        }
        long first = -1;
        long twin = -1;
        for (int i = copies - 1; i >= 0; i--) {
            if (Bytes.i64(b, at + 48 + i * 32) == own) {
                twin = first;
                first = Bytes.i64(b, at + 56 + i * 32);
            }
        }
        if (first < 0) {
            problem("A part of the file system is on another disk.");
        } else {
            chunks.put(logical, new Chunk(logical, Bytes.i64(b, at), first, twin, type));
        }
        return 48 + copies * 32;
    }

    private long place(long logical) {
        Map.Entry<Long, Chunk> c = chunks.floorEntry(logical);
        return c == null || logical - c.getKey() >= c.getValue().length ? -1 : c.getValue().physical + logical - c.getKey();
    }

    private byte[] load(long logical) throws IOException {
        byte[] b = nodes.get(logical);
        if (b == null) {
            b = new byte[nodeSize];
            long at = place(logical);
            if (at < 0 || disk.read(at, b, nodeSize) < nodeSize || Bytes.i64(b, 48) != logical) {
                throw new IOException("a part of the file table could not be read");
            }
            nodes.put(logical, b);
        }
        return b;
    }

    /** All entries between the two keys, in order. */
    private void tree(long logical, int depth, Key from, Key to, Item out) throws IOException {
        byte[] b = load(logical);
        int n = Math.min(Bytes.i32(b, 96), nodeSize / 25);
        boolean leaf = b[100] == 0;
        if (depth > 8) {
            throw new IOException("the file table is damaged");
        }
        for (int i = 0; i < n; i++) {
            int k = HEAD + i * (leaf ? 25 : 33);
            long id = Bytes.i64(b, k);
            int type = Bytes.u8(b, k + 8);
            long offset = Bytes.i64(b, k + 9);
            if (to.compare(id, type, offset) < 0) {
                return;
            }
            if (leaf) {
                int at = HEAD + Bytes.i32(b, k + 17);
                int length = Bytes.i32(b, k + 21);
                if (from.compare(id, type, offset) <= 0 && at >= HEAD && length >= 0 && at + length <= nodeSize) {
                    out.item(id, type, offset, b, at, length);
                }
            } else if (i + 1 == n || from.compare(Bytes.i64(b, k + 33), Bytes.u8(b, k + 41), Bytes.i64(b, k + 42)) <= 0) {
                try {
                    tree(Bytes.i64(b, k + 17), depth + 1, from, to, out);
                } catch (IndexOutOfBoundsException e) {
                    problem("A part of the file table is damaged.");
                }
            }
        }
    }

    // ---------------------------------------------------------------- files

    private static long key(Volume v, long number) {
        return (long) v.number << 48 | number & 0xFFFFFFFFFFFFL;
    }

    /** Where a subvolume appears when the whole disk is opened. */
    private void path(Volume v) {
        StringBuilder path = new StringBuilder("/");
        Set<Long> seen = new HashSet<>();
        for (Volume x = v; x != null && x.parent != 0 && seen.add(x.id); x = volumes.get(x.parent)) {
            Volume up = volumes.get(x.parent);
            String folder = "";
            try {
                folder = up == null ? "" : folder(up, x.folder);
            } catch (IOException e) {
                problem("The place of a subvolume could not be read.");
            }
            path.insert(0, "/" + folder + x.name);
        }
        v.path = path.toString();
    }

    private String folder(Volume v, long number) throws IOException {
        StringBuilder path = new StringBuilder();
        for (int i = 0; number != FIRST && i < 200; i++) {
            long[] up = new long[1];
            String[] name = new String[1];
            tree(v.tree, 0, new Key(number, NAME, 0), new Key(number, NAME, -1), (id, type, offset, b, at, n) -> {
                up[0] = offset;
                name[0] = text(b, at + 10, Bytes.u16(b, at + 8));
            });
            if (name[0] == null) {
                break;
            }
            path.insert(0, name[0] + "/");
            number = up[0];
        }
        return path.toString();
    }

    private static Version version(byte[] b, int at) {
        return new Version(Bytes.i64(b, at + 8), 0, Bytes.i32(b, at + 52), Bytes.i32(b, at + 40), Bytes.i64(b, at), Bytes.i64(b, at + 16), time(b, at + 136), time(b, at + 124),
                time(b, at + 148));
    }

    @Override
    public void walk(Visitor v, BooleanSupplier cancelled) throws IOException {
        for (Volume x : volumes.values()) {
            if (x.of == null && !cancelled.getAsBoolean()) {
                try {
                    files(x, v, cancelled);
                } catch (IOException e) {
                    problem("The files of " + x.path + " could not be read completely.");
                }
            }
        }
    }

    private void files(Volume x, Visitor v, BooleanSupplier cancelled) throws IOException {
        Map<Long, Object[]> folders = new HashMap<>();         // number -> folder above it, name
        Key all = new Key(FIRST, 0, 0);
        Key end = new Key(LAST, 255, -1);
        long[] now = new long[2];
        tree(x.tree, 0, all, end, (id, type, offset, b, at, n) -> {
            if (type == INODE && n >= 160) {
                now[0] = id;
                now[1] = Bytes.i32(b, at + 52) & 0xF000;
            } else if (type == NAME && now[0] == id && now[1] == 0x4000) {
                folders.put(id, new Object[]{offset, text(b, at + 10, Bytes.u16(b, at + 8))});
            }
        });
        Map<Long, String> paths = new HashMap<>();
        paths.put(FIRST, x.path);
        Object[] file = new Object[1];
        tree(x.tree, 0, all, end, (id, type, offset, b, at, n) -> {
            if (cancelled.getAsBoolean()) {
                throw new IOException("cancelled");
            }
            if (type == INODE && n >= 160) {
                file[0] = new Object[]{id, Arrays.copyOfRange(b, at, at + 160)};
            } else if (type == NAME || type == LONG_NAME) {
                Object[] f = (Object[]) file[0];
                if (f == null || (Long) f[0] != id) {
                    return;
                }
                boolean extended = type == LONG_NAME;
                long up = extended ? Bytes.i64(b, at) : offset;
                for (int p = at + (extended ? 8 : 0); p + 10 < at + n; ) {
                    int length = Bytes.u16(b, p + 8);
                    byte[] r = (byte[]) f[1];
                    if (id != FIRST) {
                        Version w = version(r, 0);
                        v.node(new Node(key(x, id), path(up, folders, paths), text(b, p + 10, length), w.mode(), w.links(), w.owner(), w.size(), time(r, 112), w.modified(),
                                w.changed(), w.created(), Bytes.i64(r, 0), w.order()));
                    }
                    if (extended) {
                        break;
                    }
                    p += 10 + length;
                }
            } else if (type == DIR_ITEM && Bytes.u8(b, at + 8) == ROOT) {
                // A subvolume or snapshot appears in its parent as a folder that points to another tree, not as a record here.
                Volume t = volumes.get(Bytes.i64(b, at));
                if (t != null && t.root != null) {
                    Version w = version(t.root, 0);
                    v.node(new Node(key(t, FIRST), path(id, folders, paths), text(b, at + 30, Bytes.u16(b, at + 27)), w.mode(), w.links(), w.owner(), w.size(),
                            time(t.root, 112), w.modified(), w.changed(), w.created(), Bytes.i64(t.root, 0), w.order()));
                }
            }
        });
    }

    private static String path(long number, Map<Long, Object[]> folders, Map<Long, String> paths) {
        Deque<Long> open = new ArrayDeque<>();
        long at = number;
        while (!paths.containsKey(at)) {
            Object[] f = folders.get(at);
            if (f == null || open.size() > 500) {
                paths.put(at, "/?/");
                break;
            }
            open.push(at);
            at = (Long) f[0];
        }
        String path = paths.get(at);
        while (!open.isEmpty()) {
            long k = open.pop();
            path += folders.get(k)[1] + "/";
            paths.put(k, path);
        }
        return path;
    }

    // ---------------------------------------------------------------- content

    @Override
    public ByteSource content(Node n) throws IOException {
        Volume v = volumes.values().stream().filter(x -> x.number == n.key() >>> 48).findFirst().orElseThrow(() -> new IOException("no such file"));
        long number = n.key() & 0xFFFFFFFFFFFFL;
        List<Piece> pieces = new ArrayList<>();
        tree(v.tree, 0, new Key(number, EXTENT, 0), new Key(number, EXTENT, -1), (id, type, offset, b, at, length) -> {
            int packing = b[at + 16];
            int ram = (int) Math.min(1 << 27, Bytes.i64(b, at + 8));
            if (b[at + 17] != 0 || packing > 3) {
                throw new IOException("a file is encrypted");
            }
            if (b[at + 20] == 0) {
                byte[] data = Arrays.copyOfRange(b, at + 21, at + length);
                pieces.add(new Piece(offset, ram, 0, () -> packing == 0 ? data : unpack(data, packing, ram)));
                return;
            }
            long start = Bytes.i64(b, at + 21);
            long packed = Bytes.i64(b, at + 29);
            long skip = Bytes.i64(b, at + 37);
            long count = Bytes.i64(b, at + 45);
            if (start == 0 || b[at + 20] == 2) {
                return;                                        // zeros
            }
            if (packing == 0) {
                for (long done = 0; done < count; ) {          // an extent may reach over the border of a chunk
                    Map.Entry<Long, Chunk> c = chunks.floorEntry(start + skip + done);
                    long place = place(start + skip + done);
                    if (place < 0) {
                        throw new IOException("a part of the file is on another disk");
                    }
                    long part = Math.min(count - done, c.getKey() + c.getValue().length - (start + skip + done));
                    pieces.add(new Piece(offset + done, part, place, null));
                    done += part;
                }
                return;
            }
            pieces.add(new Piece(offset, count, skip, () -> {
                byte[] data = new byte[(int) Math.min(packed, 1 << 24)];
                long place = place(start);
                if (place < 0 || disk.read(place, data, data.length) < data.length) {
                    throw new IOException("a compressed file could not be read");
                }
                return unpack(data, packing, ram);
            }));
        });
        return pieces(disk, pieces, n.size());
    }

    private byte[] unpack(byte[] data, int packing, int size) throws IOException {
        if (packing == 3) {
            return Zstd.unpack(data, 0, size);
        }
        if (packing == 2) {
            return Lzo.unpack(data, sector, size);
        }
        Inflater i = new Inflater();
        try {
            i.setInput(data);
            byte[] out = new byte[size];
            int n = 0;
            while (n < size && !i.finished()) {
                int k = i.inflate(out, n, size - n);
                if (k == 0) {
                    break;
                }
                n += k;
            }
            return Arrays.copyOf(out, n);
        } catch (DataFormatException e) {
            throw new IOException("a compressed file is damaged", e);
        } finally {
            i.end();
        }
    }

    // ---------------------------------------------------------------- older copies

    @Override
    public void past(BooleanSupplier cancelled) throws IOException {
        Map<Long, Volume> origin = new HashMap<>();
        volumes.values().forEach(v -> origin.put(v.id, v.of == null ? v : v.of));
        boolean crc = Bytes.u16(s, 196) == 0;
        byte[] piece = new byte[1 << 20];
        byte[] second = new byte[1 << 20];
        byte[] b = new byte[nodeSize];
        long done = 0;
        Map<Long, Long> firmAt = new HashMap<>();
        for (Chunk c : chunks.values()) {
            if ((c.type & 4) == 0) {
                continue;
            }
            for (long at = 0; at < c.length && copies < MAX_COPIES; at += piece.length) {
                if (cancelled.getAsBoolean()) {
                    return;
                }
                if ((done += piece.length) > MAX_PAST) {
                    problem("Only the first 2 GB of its file tables were searched for older copies.");
                    sortPast();
                    return;
                }
                int n = disk.read(c.physical + at, piece, (int) Math.min(piece.length, c.length - at));
                boolean twice = c.twin >= 0 && disk.read(c.twin + at, second, n) == n && !Arrays.equals(piece, 0, n, second, 0, n);
                for (int i = 0; i + nodeSize <= n; i += nodeSize) {
                    if (twice && !Arrays.equals(piece, i, i + nodeSize, second, i, i + nodeSize) && Bytes.i64(second, i + 48) == c.logical + at + i
                            && Bytes.i64(second, i + 80) == Bytes.i64(piece, i + 80) && second[i + 100] == 0 && origin.containsKey(Bytes.i64(second, i + 88))) {
                        twin(origin.get(Bytes.i64(second, i + 88)), Arrays.copyOfRange(second, i, i + nodeSize));
                    }
                    // A list of file records of this file system, in the place where it was written.
                    if (Bytes.i64(piece, i + 48) != c.logical + at + i || piece[i + 100] != 0 || !origin.containsKey(Bytes.i64(piece, i + 88))) {
                        continue;
                    }
                    System.arraycopy(piece, i, b, 0, nodeSize);
                    if (crc) {
                        CRC32C sum = new CRC32C();
                        sum.update(b, 32, nodeSize - 32);
                        if ((int) sum.getValue() != Bytes.i32(b, 0)) {
                            continue;
                        }
                    }
                    copy(origin.get(Bytes.i64(b, 88)), b, firmAt);
                }
            }
        }
        sortPast();
    }

    /** Both copies are written with the same number, so they must be the same. */
    private void twin(Volume v, byte[] b) {
        int n = Math.min(Bytes.i32(b, 96), nodeSize / 25);
        for (int i = 0; i < n; i++) {
            int k = HEAD + i * 25;
            int at = HEAD + Bytes.i32(b, k + 17);
            if (Bytes.u8(b, k + 8) == INODE && Bytes.i32(b, k + 21) >= 160 && at >= HEAD && at + 160 <= nodeSize) {
                twins.put(key(v, Bytes.i64(b, k)), version(b, at));
            }
        }
    }

    private void copy(Volume v, byte[] b, Map<Long, Long> firmAt) {
        long written = Bytes.i64(b, 80);
        int n = Math.min(Bytes.i32(b, 96), nodeSize / 25);
        for (int i = 0; i < n; i++) {
            int k = HEAD + i * 25;
            int at = HEAD + Bytes.i32(b, k + 17);
            if (Bytes.u8(b, k + 8) != INODE || Bytes.i32(b, k + 21) < 160 || at < HEAD || at + 160 > nodeSize) {
                continue;
            }
            long key = key(v, Bytes.i64(b, k));
            Version x = version(b, at);
            List<Version> h = history.get(key);
            if (h == null || h.stream().noneMatch(o -> o.order() == x.order() && o.same(x))) {
                remember(key, x);
            }
            // Within one transaction a record can change several times; a list written later holds the final state.
            Version old = firm.get(key);
            if (written > x.order() && (old == null || old.order() < x.order() || old.order() == x.order() && firmAt.get(key) > written)) {
                firm.put(key, x);
                firmAt.put(key, written);
            }
        }
    }
}
