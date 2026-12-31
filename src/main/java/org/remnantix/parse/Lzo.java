package org.remnantix.parse;

import java.io.IOException;
import java.util.Arrays;
import org.remnantix.core.Bytes;

/** Unpacks LZO1X data, the oldest kind of fast compression in Btrfs. */
final class Lzo {

    private final byte[] in;
    private int at;
    private byte[] out;
    private int size;

    private Lzo(byte[] in, int size) {
        this.in = in;
        out = new byte[size + 16];                             // a few bytes of slack: the last token may reach just past the end
    }

    private void room(int more) {
        if (size + more > out.length) {
            out = Arrays.copyOf(out, Math.max(size + more, out.length + (out.length >> 1) + 16));
        }
    }

    /** Btrfs packs each sector by itself; the length of a piece never crosses the border of a sector. */
    static byte[] unpack(byte[] data, int sector, int size) throws IOException {
        try {
            Lzo l = new Lzo(data, size);
            int end = Math.min(data.length, Bytes.i32(data, 0));
            int p = 4;
            while (p + 4 <= end && l.size < size) {
                if (sector - p % sector < 4) {
                    p += sector - p % sector;
                    continue;
                }
                int length = Bytes.i32(data, p);
                if (length <= 0 || p + 4 + length > data.length) {
                    throw new IOException("damaged LZO data");
                }
                l.at = p + 4;
                l.piece();
                p += 4 + length;
            }
            return Arrays.copyOf(l.out, Math.min(l.size, size));
        } catch (IndexOutOfBoundsException e) {
            throw new IOException("damaged LZO data", e);
        }
    }

    private int next() {
        return Bytes.u8(in, at++);
    }

    private int more(int value, int most) {
        if (value != 0) {
            return value;
        }
        int n = most;
        while (in[at] == 0) {
            n += 255;
            at++;
        }
        return n + next();
    }

    private void plain(int n) {
        room(n);
        System.arraycopy(in, at, out, size, n);
        at += n;
        size += n;
    }

    private void copy(int distance, int n) throws IOException {
        if (distance > size) {
            throw new IOException("damaged LZO data");
        }
        room(n);
        for (int i = 0; i < n; i++, size++) {
            out[size] = out[size - distance];
        }
    }

    private void piece() throws IOException {
        int state = 0;
        if (Bytes.u8(in, at) > 17) {
            int n = next() - 17;
            plain(n);
            state = Math.min(n, 4);
        }
        while (true) {
            int t = next();
            int rest = t & 3;
            if (t < 16) {
                if (state == 0) {
                    plain(more(t, 15) + 3);
                    state = 4;
                    continue;
                }
                int far = next() << 2;
                copy(far + (t >> 2) + (state == 4 ? 2049 : 1), state == 4 ? 3 : 2);
            } else if (t < 64) {
                boolean far = t < 32;
                int n = far ? more(t & 7, 7) + 2 : more(t & 31, 31) + 2;
                int d = Bytes.u16(in, at);
                at += 2;
                rest = d & 3;
                int distance = far ? 16384 + ((t & 8) << 11) + (d >> 2) : (d >> 2) + 1;
                if (far && distance == 16384) {
                    return;
                }
                copy(distance, n);
            } else {
                int distance = (next() << 3) + (t >> 2 & 7) + 1;
                copy(distance, t < 128 ? 3 + (t >> 5 & 1) : 5 + (t >> 5 & 3));
            }
            plain(rest);
            state = rest;
        }
    }
}
