package org.remnantix.testdata;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.ZoneOffset;

/** A small USB stick with FAT16 or exFAT, written the way Windows does it: the next place in the folder, the next free cluster. */
public final class FatDisk {

    private static final int SECTOR = 512;
    private static final int SECTORS = 10_000;
    private static final int TABLE = 40;                       // sectors
    private static final int ROOT = 32;                        // sectors, FAT16 only

    private final byte[] disk = new byte[SECTORS * SECTOR];
    private final ByteBuffer b = ByteBuffer.wrap(disk).order(ByteOrder.LITTLE_ENDIAN);
    private final boolean extended;
    private final int data;                                    // first sector of the clusters
    private int next = 2;

    /** A folder, or the place of an entry. */
    public record Place(int entry, int content) {
    }

    public FatDisk(boolean extended, double formatted) {
        this.extended = extended;
        b.put(510, (byte) 0x55).put(511, (byte) 0xAA);
        disk[0] = (byte) 0xEB;
        if (extended) {
            data = 8 + 128;
            put(3, "EXFAT   ");
            b.putLong(72, SECTORS).putInt(80, 8).putInt(84, 128).putInt(88, data).putInt(92, SECTORS - data).putInt(96, 5).putInt(100, 0x1234).putShort(104, (short) 0x100);
            b.put(108, (byte) 9).put(109, (byte) 0).put(110, (byte) 1).put(111, (byte) 0x80);
            table(0, 0xFFFFFFF8);
            table(1, -1);
            next = 5;
            int root = cluster(8);
            int label = root * 0 + at(root);
            b.put(label, (byte) 0x83).put(label + 1, (byte) 5);
            for (int i = 0; i < 5; i++) {
                b.putChar(label + 2 + i * 2, "STICK".charAt(i));
            }
            b.put(label + 32, (byte) 0x81).putInt(label + 52, 2).putLong(label + 56, (SECTORS - data + 7) / 8);
            for (int c = 2; c < 5; c++) {
                table(c, c == 4 ? -1 : c + 1);
            }
        } else {
            data = 1 + 2 * TABLE + ROOT;
            put(3, "MSDOS5.0");
            b.putShort(11, (short) SECTOR).put(13, (byte) 1).putShort(14, (short) 1).put(16, (byte) 2).putShort(17, (short) (ROOT * 16)).putShort(19, (short) SECTORS);
            b.put(21, (byte) 0xF8).putShort(22, (short) TABLE).put(36, (byte) 0x80).put(38, (byte) 0x29).putInt(39, 0x1234);
            put(43, "STICK      FAT16   ");
            table(0, 0xFFF8);
            table(1, 0xFFFF);
            int label = slot(root());
            put(label, "STICK      ");
            disk[label + 11] = 8;
            time(label, 0, formatted);
        }
    }

    private void put(int at, String s) {
        byte[] t = s.getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(t, 0, disk, at, t.length);
    }

    private int at(int cluster) {
        return (data + cluster - 2) * SECTOR;
    }

    private void table(int cluster, int value) {
        if (extended) {
            b.putInt(8 * SECTOR + cluster * 4, value);
        } else {
            b.putShort(SECTOR + cluster * 2, (short) value).putShort((1 + TABLE) * SECTOR + cluster * 2, (short) value);
        }
    }

    private int cluster(int n) {
        int first = next;
        for (int i = 0; i < n; i++) {
            table(next, i == n - 1 ? -1 : next + 1);
            if (extended) {
                disk[at(2) + (next - 2) / 8] |= (byte) (1 << (next - 2) % 8);
            }
            next++;
        }
        return first;
    }

    /** The top folder. */
    public Place root() {
        return new Place(-1, extended ? at(5) : (1 + 2 * TABLE) * SECTOR);
    }

    private int slot(Place folder) {
        int p = folder.content;
        while (disk[p] != 0) {
            p += 32;
        }
        return p;
    }

    /** Writes a time to an entry: 0 creation, 1 change. */
    private void time(int entry, int which, double t) {
        LocalDateTime d = LocalDateTime.ofEpochSecond((long) t, 0, ZoneOffset.UTC);
        int date = d.getYear() - 1980 << 9 | d.getMonthValue() << 5 | d.getDayOfMonth();
        int time = d.getHour() << 11 | d.getMinute() << 5 | d.getSecond() / 2;
        int rest = (int) Math.round((t - Math.floor(t)) * 100) + d.getSecond() % 2 * 100;
        if (extended) {
            b.putInt(entry + 8 + which * 4, date << 16 | time).put(entry + 20 + which, (byte) rest).put(entry + 22 + which, (byte) 0x80);
        } else if (which == 0 && disk[entry + 11] != 8) {
            b.put(entry + 13, (byte) rest).putShort(entry + 14, (short) time).putShort(entry + 16, (short) date);
        } else {
            b.putShort(entry + 22, (short) time).putShort(entry + 24, (short) date);
        }
    }

    public Place file(Place folder, String name, double created, double modified) {
        return add(folder, name, created, modified, false);
    }

    public Place folder(Place folder, String name, double created) {
        Place p = add(folder, name, created, created, true);
        if (!extended) {
            put(p.content, ".          ");
            put(p.content + 32, "..         ");
            for (int i = 0; i < 2; i++) {
                disk[p.content + 32 * i + 11] = 16;
                time(p.content + 32 * i, 0, created);
                time(p.content + 32 * i, 1, created);
            }
        }
        return p;
    }

    private Place add(Place folder, String name, double created, double modified, boolean isFolder) {
        int p = slot(folder);
        int first = cluster(isFolder ? 8 : 2);
        int size = isFolder ? extended ? 4096 : 0 : 900;
        if (extended) {
            b.put(p, (byte) 0x85).put(p + 1, (byte) 2).putShort(p + 4, (short) (isFolder ? 16 : 32));
            b.put(p + 32, (byte) 0xC0).put(p + 33, (byte) 1).put(p + 35, (byte) name.length()).putLong(p + 40, size).putInt(p + 52, first).putLong(p + 56, size);
            b.put(p + 64, (byte) 0xC1);
            for (int i = 0; i < name.length(); i++) {
                b.putChar(p + 66 + i * 2, name.charAt(i));
            }
        } else {
            int dot = name.indexOf('.');
            put(p, String.format("%-8s%-3s", dot < 0 ? name : name.substring(0, dot), dot < 0 ? "" : name.substring(dot + 1)));
            b.put(p + 11, (byte) (isFolder ? 16 : 32)).putShort(p + 26, (short) first).putInt(p + 28, size);
        }
        Place out = new Place(p, at(first));
        dates(out, created, modified);
        return out;
    }

    /** What a program does that sets the dates of a file. */
    public void dates(Place file, double created, double modified) {
        time(file.entry, 0, created);
        time(file.entry, 1, modified);
        if (extended) {
            int sum = 0;
            for (int i = 0; i < 96; i++) {
                if (i != 2 && i != 3) {
                    sum = ((sum & 1) << 15) + (sum >> 1) + (disk[file.entry + i] & 0xFF) & 0xFFFF;
                }
            }
            b.putShort(file.entry + 2, (short) sum);
        }
    }

    /** What a hex editor does. */
    public void edit(Place file, int offset, int value) {
        disk[file.entry + offset] = (byte) value;
    }

    public Path write(Path target) throws IOException {
        return Files.write(target, disk);
    }
}
