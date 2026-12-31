package org.remnantix.parse;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BooleanSupplier;
import org.remnantix.core.ByteSource;
import org.remnantix.parse.ExtJournal.Version;

/** A file system that Autopsy cannot open. Remnantix reads it by itself, and never writes to it. */
public abstract class OwnDisk {

    /**
     * A file or folder. Times are in seconds since 1970, 0 when unknown.
     *
     * @param key    identifies the file record on this disk
     * @param folder path of the folder, with a slash at the end
     * @param owner  changes when the record is used for another file
     * @param born   number of the write that made the file, 0 when the file system does not keep it
     * @param order  number of the last write of the file record; such numbers only grow
     */
    public record Node(long key, String folder, String name, int mode, int links, long owner, long size, double accessed, double modified, double changed,
            double created, long born, long order) {

        public boolean isFile() {
            return (mode & 0xF000) == 0x8000;
        }

        public boolean isFolder() {
            return (mode & 0xF000) == 0x4000;
        }

        public boolean isLink() {
            return (mode & 0xF000) == 0xA000;
        }

        public String path() {
            return folder + name;
        }

        public Version version() {
            return new Version(order, 0, mode, links, owner, size, modified, changed, created);
        }
    }

    public interface Visitor {
        void node(Node n) throws IOException;
    }

    /** Older copies of file records that are still on the disk, oldest first. */
    public final Map<Long, List<Version>> history = new HashMap<>();
    public int copies;
    /** Parts that could not be read, in words for the report. */
    public final List<String> problems = new ArrayList<>();

    /** The file system in this part of the disk; null when Remnantix has no reader for it. */
    public static OwnDisk open(ByteSource part) throws IOException {
        ByteSource s = new Cached(part);
        OwnDisk d = Xfs.find(s);
        return d != null ? d : Btrfs.find(s);
    }

    public abstract String type();

    /** When the file system was made, in seconds since 1970; 0 when unknown. */
    public abstract double made() throws IOException;

    public abstract long size();

    public abstract long free();

    /** Collects the older copies of file records. */
    public abstract void past(BooleanSupplier cancelled) throws IOException;

    /** Shows every file and folder. */
    public abstract void walk(Visitor v, BooleanSupplier cancelled) throws IOException;

    /** The content of a file; for a link, its target. */
    public abstract ByteSource content(Node n) throws IOException;

    /** The older copy that must agree with the record on the disk; null when nothing can be said. */
    public abstract Version expected(Node n);

    void remember(long key, Version v) {
        history.computeIfAbsent(key, k -> new ArrayList<>(2)).add(v);
        copies++;
    }

    /** Puts the copies in order and leaves out those that show nothing new. */
    void sortPast() {
        for (List<Version> h : history.values()) {
            h.sort(java.util.Comparator.comparingLong(Version::order));
            for (int k = h.size() - 1; k > 0; k--) {
                if (h.get(k).same(h.get(k - 1))) {
                    h.remove(k);
                }
            }
        }
    }

    void problem(String text) {
        if (problems.size() < 5 && !problems.contains(text)) {
            problems.add(text);
        }
    }

    // ---------------------------------------------------------------- files made of pieces

    /** Bytes of a file: from the disk, unpacked, or zeros when both are missing. */
    record Piece(long at, long length, long disk, Packed packed) {
    }

    /** Compressed bytes on the disk. */
    interface Packed {
        byte[] unpack() throws IOException;
    }

    static ByteSource pieces(ByteSource disk, List<Piece> pieces, long size) {
        pieces.sort(java.util.Comparator.comparingLong(Piece::at));
        return new ByteSource() {
            private Piece open;
            private byte[] unpacked;

            @Override
            public long size() {
                return size;
            }

            @Override
            public int read(long offset, byte[] buffer, int length) throws IOException {
                if (offset < 0 || offset >= size) {
                    return 0;
                }
                int n = (int) Math.min(length, size - offset);
                java.util.Arrays.fill(buffer, 0, n, (byte) 0);
                int low = 0;
                int high = pieces.size();
                while (low < high) {                           // the first piece that ends behind the offset
                    int mid = (low + high) >>> 1;
                    if (pieces.get(mid).at + pieces.get(mid).length <= offset) {
                        low = mid + 1;
                    } else {
                        high = mid;
                    }
                }
                for (int i = low; i < pieces.size() && pieces.get(i).at < offset + n; i++) {
                    Piece p = pieces.get(i);
                    long from = Math.max(offset, p.at);
                    int part = (int) (Math.min(offset + n, p.at + p.length) - from);
                    if (part <= 0) {
                        continue;
                    }
                    byte[] b;
                    int start = 0;
                    if (p.packed != null) {
                        if (open != p) {
                            unpacked = p.packed.unpack();
                            open = p;
                        }
                        b = unpacked;
                        start = (int) (p.disk + from - p.at);
                        part = Math.min(part, b.length - start);
                    } else if (p.disk >= 0) {
                        b = new byte[part];
                        part = disk.read(p.disk + from - p.at, b, part);
                    } else {
                        continue;
                    }
                    if (part > 0) {
                        System.arraycopy(b, start, buffer, (int) (from - offset), part);
                    }
                }
                return n;
            }
        };
    }

    /** Keeps what was read last, because file systems are read in very small pieces. */
    static final class Cached implements ByteSource {
        private static final int BLOCK = 1 << 16;
        private static final int BLOCKS = 256;
        private final ByteSource source;
        private final Map<Long, byte[]> blocks = new java.util.LinkedHashMap<>(BLOCKS * 2, 0.75f, true) {
            private static final long serialVersionUID = 1L;

            @Override
            protected boolean removeEldestEntry(Map.Entry<Long, byte[]> e) {
                return size() > BLOCKS;
            }
        };

        Cached(ByteSource source) {
            this.source = source;
        }

        @Override
        public long size() {
            return source.size();
        }

        @Override
        public int read(long offset, byte[] buffer, int length) throws IOException {
            if (offset < 0 || offset >= source.size()) {
                return 0;
            }
            if (length >= BLOCK * 4) {
                return source.read(offset, buffer, (int) Math.min(length, source.size() - offset));
            }
            int done = 0;
            while (done < length && offset + done < source.size()) {
                long number = (offset + done) / BLOCK;
                byte[] b = blocks.get(number);
                if (b == null) {
                    b = new byte[(int) Math.min(BLOCK, source.size() - number * BLOCK)];
                    int n = source.read(number * BLOCK, b, b.length);
                    if (n < b.length) {
                        b = java.util.Arrays.copyOf(b, Math.max(0, n));
                    }
                    blocks.put(number, b);
                }
                int in = (int) (offset + done - number * BLOCK);
                int n = Math.min(length - done, b.length - in);
                if (n <= 0) {
                    break;
                }
                System.arraycopy(b, in, buffer, done, n);
                done += n;
            }
            return done;
        }
    }
}
