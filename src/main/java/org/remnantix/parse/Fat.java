package org.remnantix.parse;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.BooleanSupplier;
import org.remnantix.core.ByteSource;
import org.remnantix.core.Bytes;

/**
 * The folders of FAT and exFAT, as they are written on the disk. These file systems keep each date only once. But the places
 * of the entries and of the content show in which order files were made.
 */
public final class Fat {

    /**
     * An entry of a folder. Times are in seconds, in the local time of the computer that wrote them; 0 when missing.
     *
     * @param address where the entry is on the disk, in bytes
     * @param slot    place in the folder
     * @param cluster first part of the disk that holds the content, 0 for an empty file
     * @param exact   the creation date has no hundredths, although this file system keeps them
     */
    public record Entry(Folder folder, long address, int slot, String name, boolean isFolder, boolean deleted, long cluster, long size, double created, double modified,
            boolean exact, boolean damaged) {

        public String path() {
            return folder.path + name;
        }
    }

    /** {@code created} is the date that the folder keeps about itself; 0 when it has none. */
    public static final class Folder {
        public final String path;
        public double created;
        public final Entry entry;

        Folder(String path, Entry entry) {
            this.path = path;
            this.entry = entry;
        }
    }

    private static final int MAX_FOLDER = 64 << 20;
    private static final int MAX_ENTRIES = 5_000_000;

    public final List<Entry> entries = new ArrayList<>();
    public final List<Folder> folders = new ArrayList<>();
    /** When the disk got its name, usually while it was formatted; 0 when it has none. */
    public double named;
    public final boolean extended;
    /** The first byte of the area with the content, where entry numbers of The Sleuth Kit begin. */
    public final long area;

    private final ByteSource disk;
    private final int sector;
    private final int cluster;
    private final long table;
    private final long data;
    private final long clusters;
    private final int width;                                   // bits per number in the table
    private final long root;
    private final int rootSize;

    private Fat(ByteSource disk, byte[] b, boolean extended) throws IOException {
        this.disk = new OwnDisk.Cached(disk);
        this.extended = extended;
        if (extended) {
            sector = 1 << b[108];
            cluster = sector << b[109];
            table = Bytes.u32(b, 80) * sector;
            data = area = Bytes.u32(b, 88) * sector;
            clusters = Bytes.u32(b, 92);
            root = Bytes.u32(b, 96);
            width = 32;
            rootSize = 0;
        } else {
            sector = Bytes.u16(b, 11);
            cluster = sector * Bytes.u8(b, 13);
            table = (long) Bytes.u16(b, 14) * sector;
            long length = Bytes.u16(b, 22) != 0 ? Bytes.u16(b, 22) : Bytes.u32(b, 36);
            rootSize = Bytes.u16(b, 17) * 32;
            area = table + Bytes.u8(b, 16) * length * sector;
            data = area + (rootSize + sector - 1) / sector * sector;
            long all = Bytes.u16(b, 19) != 0 ? Bytes.u16(b, 19) : Bytes.u32(b, 32);
            clusters = (all * sector - data) / cluster;
            width = clusters < 4085 ? 12 : clusters < 65525 ? 16 : 32;
            root = width == 32 ? Bytes.u32(b, 44) : 0;
        }
    }

    /** Null when this is another file system. */
    public static Fat read(ByteSource disk, BooleanSupplier cancelled) throws IOException {
        byte[] b = new byte[512];
        if (disk.read(0, b, 512) < 512 || Bytes.u16(b, 510) != 0xAA55) {
            return null;
        }
        boolean extended = Bytes.is(b, 3, "EXFAT   ");
        if (extended ? b[108] < 9 || b[108] > 12 || b[109] < 0 || b[108] + b[109] > 25
                : Integer.bitCount(Bytes.u16(b, 11)) != 1 || Bytes.u16(b, 11) < 512 || Bytes.u16(b, 11) > 4096 || Integer.bitCount(Bytes.u8(b, 13)) != 1 || b[16] < 1 || b[16] > 4) {
            return null;
        }
        Fat f = new Fat(disk, b, extended);
        f.walk(cancelled);
        return f;
    }

    private void walk(BooleanSupplier cancelled) throws IOException {
        Deque<Object[]> waiting = new ArrayDeque<>();
        Set<Long> seen = new HashSet<>();
        Folder top = new Folder("/", null);
        folders.add(top);
        waiting.add(new Object[]{top, root, false, extended || width == 32 ? 0L : (long) rootSize});
        while (!waiting.isEmpty() && !cancelled.getAsBoolean() && entries.size() < MAX_ENTRIES) {
            Object[] w = waiting.poll();
            Folder f = (Folder) w[0];
            long first = (Long) w[1];
            List<long[]> places = new ArrayList<>();           // on the disk, length
            if (first == 0) {
                places.add(new long[]{area, rootSize});
            } else if (seen.add(first) && f.path.length() < 4096) {
                places = chain(first, (Boolean) w[2], (Long) w[3]);
            }
            int total = 0;
            for (long[] p : places) {
                total += (int) p[1];
            }
            byte[] b = new byte[total];
            long[] address = new long[total / 32];
            int n = 0;
            for (long[] p : places) {
                byte[] part = new byte[(int) p[1]];
                disk.read(p[0], part, part.length);
                System.arraycopy(part, 0, b, n, part.length);
                for (int i = 0; i < part.length / 32; i++) {
                    address[n / 32 + i] = p[0] + i * 32L;
                }
                n += part.length;
            }
            int before = entries.size();
            if (extended) {
                exfat(f, b, address);
            } else {
                fat(f, b, address);
            }
            for (Entry e : entries.subList(before, entries.size())) {
                if (e.isFolder && !e.deleted && e.cluster >= 2) {
                    Folder below = new Folder(f.path + e.name + "/", e);
                    folders.add(below);
                    waiting.add(new Object[]{below, e.cluster, extended && whole.contains(e.address), e.size});
                }
            }
        }
    }

    /** Folders whose clusters follow each other without a note in the table. */
    private final Set<Long> whole = new HashSet<>();

    private List<long[]> chain(long first, boolean together, long size) throws IOException {
        List<long[]> out = new ArrayList<>();
        long c = first;
        long total = 0;
        long most = extended && size > 0 ? Math.min(size, MAX_FOLDER) : MAX_FOLDER;
        byte[] b = new byte[4];
        while (c >= 2 && c < clusters + 2 && total < most) {
            out.add(new long[]{data + (c - 2) * cluster, cluster});
            total += cluster;
            if (together) {
                c++;
                continue;
            }
            if (width == 12) {
                disk.read(table + c + c / 2, b, 2);
                int v = Bytes.u16(b, 0);
                c = c % 2 == 0 ? v & 0xFFF : v >> 4;
                c = c >= 0xFF7 ? -1 : c;
            } else if (width == 16) {
                disk.read(table + c * 2, b, 2);
                c = Bytes.u16(b, 0);
                c = c >= 0xFFF7 ? -1 : c;
            } else {
                disk.read(table + c * 4, b, 4);
                c = extended ? Bytes.u32(b, 0) : Bytes.u32(b, 0) & 0xFFFFFFF;
                c = c >= 0xFFFFFF7 ? -1 : c;
            }
        }
        return out;
    }

    /** Date and time as DOS stored them. */
    private static double time(int date, int time, int hundredths) {
        int month = date >> 5 & 15;
        int day = date & 31;
        if (month < 1 || month > 12 || day < 1 || time >> 11 > 23 || (time >> 5 & 63) > 59 || (time & 31) > 29) {
            return 0;
        }
        try {
            return java.time.LocalDateTime.of(1980 + (date >> 9), month, day, time >> 11, time >> 5 & 63, (time & 31) * 2).toEpochSecond(java.time.ZoneOffset.UTC)
                    + Math.min(hundredths, 199) / 100.0;
        } catch (java.time.DateTimeException e) {
            return 0;
        }
    }

    // ---------------------------------------------------------------- FAT12, FAT16, FAT32

    private void fat(Folder f, byte[] b, long[] address) {
        StringBuilder longName = new StringBuilder();
        int sum = -1;
        for (int i = 0; i + 32 <= b.length; i += 32) {
            int first = Bytes.u8(b, i);
            if (first == 0) {
                break;
            }
            int attributes = b[i + 11];
            if ((attributes & 0x3F) == 0x0F) {
                if (first != 0xE5) {
                    if ((first & 0x40) != 0) {
                        longName.setLength(0);
                        sum = Bytes.u8(b, i + 13);
                    }
                    longName.insert(0, Bytes.utf16(b, i + 1, 10) + Bytes.utf16(b, i + 14, 12) + Bytes.utf16(b, i + 28, 4));
                }
                continue;
            }
            double created = time(Bytes.u16(b, i + 16), Bytes.u16(b, i + 14), Bytes.u8(b, i + 13));
            double modified = time(Bytes.u16(b, i + 24), Bytes.u16(b, i + 22), 0);
            if ((attributes & 8) != 0) {
                if (first != 0xE5 && f.entry == null) {
                    named = modified;
                }
            } else if (first == '.') {
                if (b[i + 1] == ' ') {
                    f.created = created;
                }
            } else {
                boolean deleted = first == 0xE5;
                String name = longName.length() > 0 && !deleted && sum == sum(b, i) ? cut(longName.toString()) : shortName(b, i, deleted);
                entries.add(new Entry(f, address[i / 32], i / 32, name, (attributes & 16) != 0, deleted, (width == 32 ? (long) Bytes.u16(b, i + 20) << 16 : 0) | Bytes.u16(b, i + 26),
                        Bytes.u32(b, i + 28), created, modified, b[i + 13] == 0, false));
            }
            longName.setLength(0);
        }
    }

    private static String cut(String s) {
        int end = s.indexOf('\0');
        return end < 0 ? s : s.substring(0, end);
    }

    private static int sum(byte[] b, int at) {
        int sum = 0;
        for (int i = 0; i < 11; i++) {
            sum = ((sum & 1) << 7) + (sum >> 1) + Bytes.u8(b, at + i) & 0xFF;
        }
        return sum;
    }

    private static String shortName(byte[] b, int at, boolean deleted) {
        String name = new String(b, at, 8, StandardCharsets.ISO_8859_1).stripTrailing();
        String end = new String(b, at + 8, 3, StandardCharsets.ISO_8859_1).stripTrailing();
        name = deleted ? "_" + (name.isEmpty() ? "" : name.substring(1)) : name;
        return ((b[at + 12] & 8) != 0 ? name.toLowerCase(java.util.Locale.ROOT) : name)
                + (end.isEmpty() ? "" : "." + ((b[at + 12] & 16) != 0 ? end.toLowerCase(java.util.Locale.ROOT) : end));
    }

    // ---------------------------------------------------------------- exFAT

    private void exfat(Folder f, byte[] b, long[] address) {
        for (int i = 0; i + 32 <= b.length; ) {
            int type = Bytes.u8(b, i);
            if (type == 0) {
                break;
            }
            int more = Bytes.u8(b, i + 1);
            if ((type & 0x7F) != 5 || more < 2 || more > 18 || i + 32 + more * 32 > b.length || (b[i + 32] & 0x7F) != 0x40) {
                i += 32;
                continue;
            }
            boolean deleted = type == 5;
            int length = (more + 1) * 32;
            int sum = 0;
            for (int k = 0; k < length; k++) {
                if (k != 2 && k != 3) {
                    sum = ((sum & 1) << 15) + (sum >> 1) + Bytes.u8(b, i + k) & 0xFFFF;
                }
            }
            int letters = Bytes.u8(b, i + 35);
            StringBuilder name = new StringBuilder();
            for (int k = 2; k <= more; k++) {
                if ((b[i + k * 32] & 0x7F) == 0x41) {
                    name.append(Bytes.utf16(b, i + k * 32 + 2, 30));
                }
            }
            name.setLength(Math.min(name.length(), letters));
            if (name.length() == 0 || name.indexOf("/") >= 0) {
                i += 32;
                continue;
            }
            boolean folder = (b[i + 4] & 16) != 0;
            if (folder && (b[i + 33] & 2) != 0) {
                whole.add(address[i / 32]);
            }
            entries.add(new Entry(f, address[i / 32], i / 32, name.toString(), folder, deleted, Bytes.u32(b, i + 52), Bytes.i64(b, i + 56),
                    zone(time(Bytes.u16(b, i + 10), Bytes.u16(b, i + 8), Bytes.u8(b, i + 20)), b[i + 22]),
                    zone(time(Bytes.u16(b, i + 14), Bytes.u16(b, i + 12), Bytes.u8(b, i + 21)), b[i + 23]), b[i + 20] == 0, !deleted && sum != Bytes.u16(b, i + 2)));
            i += length;
        }
    }

    /** exFAT also notes the difference to UTC, in quarters of an hour. */
    private static double zone(double t, byte offset) {
        return t == 0 || offset >= 0 ? t : t - ((offset & 0x7F) << 25 >> 25) * 900;
    }

    @Override
    public String toString() {
        return (extended ? "exFAT " : "FAT" + width + " ") + entries.size() + " " + Arrays.asList(entries.size() > 20 ? entries.subList(0, 20).toArray() : entries.toArray());
    }
}
