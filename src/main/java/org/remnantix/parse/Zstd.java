package org.remnantix.parse;

import java.io.IOException;
import java.util.Arrays;
import org.remnantix.core.Bytes;

/** Unpacks Zstandard data (RFC 8878), which Btrfs uses for compressed files. */
final class Zstd {

    private static final int[] LL_BASE = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024, 2048, 4096,
        8192, 16384, 32768, 65536};
    private static final int[] LL_BITS = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    private static final int[] ML_BASE = {3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 37, 39,
        41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051, 4099, 8195, 16387, 32771, 65539};
    private static final int[] ML_BITS = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7,
        8, 9, 10, 11, 12, 13, 14, 15, 16};
    private static final Table LL_DEFAULT = Table.of(new int[]{4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1, -1, -1, -1, -1},
            36, 6);
    private static final Table ML_DEFAULT = Table.of(new int[]{1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1}, 53, 6);
    private static final Table OF_DEFAULT = Table.of(new int[]{1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1}, 29, 5);

    private final byte[] in;
    private final int limit;
    private int at;
    private byte[] out;
    private int size;
    private Table literalLengths;
    private Table offsets;
    private Table matchLengths;
    private byte[] symbol;                                     // of the Huffman code, by the next bits
    private byte[] bits;
    private int codeLength;
    private final int[] repeated = {1, 4, 8};

    private Zstd(byte[] in, int from, int limit) {
        this.in = in;
        this.limit = limit;
        at = from;
        out = new byte[Math.min(limit, 1 << 17)];
    }

    /** At most {@code limit} bytes of the first frame. */
    static byte[] unpack(byte[] data, int from, int limit) throws IOException {
        try {
            Zstd z = new Zstd(data, from, limit);
            z.frame();
            return Arrays.copyOf(z.out, z.size);
        } catch (IndexOutOfBoundsException | NegativeArraySizeException e) {
            throw new IOException("damaged zstd data", e);
        }
    }

    private static int top(int x) {
        return 31 - Integer.numberOfLeadingZeros(x);
    }

    private static void check(boolean good) throws IOException {
        if (!good) {
            throw new IOException("damaged zstd data");
        }
    }

    private void frame() throws IOException {
        check(Bytes.i32(in, at) == 0xFD2FB528);
        int head = Bytes.u8(in, at + 4);
        boolean single = (head & 32) != 0;
        at += 5 + (single ? 0 : 1) + new int[]{0, 1, 2, 4}[head & 3] + new int[]{single ? 1 : 0, 2, 4, 8}[head >> 6];
        boolean last = false;
        while (!last && size < limit) {
            int h = Bytes.u8(in, at) | Bytes.u16(in, at + 1) << 8;
            at += 3;
            last = (h & 1) != 0;
            int length = h >> 3;
            switch (h >> 1 & 3) {
                case 0 -> {
                    put(in, at, length);
                    at += length;
                }
                case 1 -> {
                    room(length);
                    Arrays.fill(out, size, size + length, in[at++]);
                    size += length;
                }
                case 2 -> {
                    int end = at + length;
                    block(end);
                    at = end;
                }
                default -> check(false);
            }
        }
        size = Math.min(size, limit);
    }

    private void room(int more) throws IOException {
        check(more >= 0 && more <= 1 << 21 && size <= limit + (1 << 18));         // the last block may reach a little past the wanted length; frame() trims it back
        if (size + more > out.length) {
            out = Arrays.copyOf(out, Math.max(size + more, out.length * 2));
        }
    }

    private void put(byte[] from, int start, int length) throws IOException {
        room(length);
        System.arraycopy(from, start, out, size, length);
        size += length;
    }

    // ---------------------------------------------------------------- one block

    private void block(int end) throws IOException {
        int b = Bytes.u8(in, at);
        int type = b & 3;
        int form = b >> 2 & 3;
        byte[] text;
        if (type < 2) {
            int n;
            if ((form & 1) == 0) {
                n = b >> 3;
                at++;
            } else if (form == 1) {
                n = Bytes.u16(in, at) >> 4;
                at += 2;
            } else {
                n = (Bytes.u16(in, at) | Bytes.u8(in, at + 2) << 16) >> 4;
                at += 3;
            }
            check(n <= 1 << 18);
            text = new byte[n];
            if (type == 0) {
                System.arraycopy(in, at, text, 0, n);
                at += n;
            } else {
                Arrays.fill(text, in[at++]);
            }
        } else {
            int width = form < 2 ? 10 : form == 2 ? 14 : 18;
            int bytes = form < 2 ? 3 : form == 2 ? 4 : 5;
            long h = 0;
            for (int i = 0; i < bytes; i++) {
                h |= (long) Bytes.u8(in, at + i) << 8 * i;
            }
            int n = (int) (h >> 4 & (1 << width) - 1);
            int packed = (int) (h >> 4 + width & (1 << width) - 1);
            at += bytes;
            int stop = at + packed;
            check(n <= 1 << 18 && stop <= end);
            if (type == 2) {
                code();
            }
            check(symbol != null);
            text = new byte[n];
            if (form == 0) {
                stream(at, stop, text, 0, n);
            } else {
                int part = (n + 3) / 4;
                int from = at + 6;
                for (int i = 0; i < 4; i++) {
                    int to = i == 3 ? stop : from + Bytes.u16(in, at + 2 * i);
                    check(to <= stop);
                    stream(from, to, text, part * i, i == 3 ? n - 3 * part : part);
                    from = to;
                }
            }
            at = stop;
        }
        sequences(text, end);
    }

    /** Reads the Huffman code of the literals. */
    private void code() throws IOException {
        int head = Bytes.u8(in, at++);
        int[] weight = new int[256];
        int n = 0;
        if (head >= 128) {
            n = head - 127;
            for (int i = 0; i < n; i++) {
                int x = Bytes.u8(in, at + i / 2);
                weight[i] = i % 2 == 0 ? x >> 4 : x & 15;
            }
            at += (n + 1) / 2;
        } else {
            int stop = at + head;
            Table t = table(2, null, null, 6, 255);
            Back r = new Back(at, stop);
            int a = r.read(t.log);
            int b = r.read(t.log);
            while (n < 254) {
                weight[n++] = t.symbol[a];
                a = t.next[a] + r.read(t.bits[a]);
                if (r.left < 0) {
                    weight[n++] = t.symbol[b];
                    break;
                }
                weight[n++] = t.symbol[b];
                b = t.next[b] + r.read(t.bits[b]);
                if (r.left < 0) {
                    weight[n++] = t.symbol[a];
                    break;
                }
            }
            at = stop;
        }
        int sum = 0;
        for (int i = 0; i < n; i++) {
            check(weight[i] <= 12);
            sum += weight[i] == 0 ? 0 : 1 << weight[i] - 1;
        }
        check(sum > 0);
        codeLength = top(sum) + 1;
        int rest = (1 << codeLength) - sum;
        check(codeLength <= 12 && Integer.bitCount(rest) == 1);
        weight[n++] = top(rest) + 1;
        symbol = new byte[1 << codeLength];
        bits = new byte[1 << codeLength];
        int place = 0;
        for (int w = 1; w <= codeLength; w++) {
            for (int s = 0; s < n; s++) {
                if (weight[s] == w) {
                    int span = 1 << w - 1;
                    Arrays.fill(symbol, place, place + span, (byte) s);
                    Arrays.fill(bits, place, place + span, (byte) (codeLength + 1 - w));
                    place += span;
                }
            }
        }
    }

    private void stream(int from, int to, byte[] text, int start, int n) throws IOException {
        Back r = new Back(from, to);
        for (int i = 0; i < n; i++) {
            int k = r.peek(codeLength);
            text[start + i] = symbol[k];
            r.left -= bits[k];
        }
        check(r.left == 0);
    }

    private void sequences(byte[] text, int end) throws IOException {
        int n = Bytes.u8(in, at++);
        if (n >= 128) {
            if (n < 255) {
                n = (n - 128 << 8) + Bytes.u8(in, at++);
            } else {
                n = Bytes.u16(in, at) + 0x7F00;
                at += 2;
            }
        }
        if (n == 0) {
            put(text, 0, text.length);
            return;
        }
        int modes = Bytes.u8(in, at++);
        literalLengths = table(modes >> 6 & 3, LL_DEFAULT, literalLengths, 9, 35);
        offsets = table(modes >> 4 & 3, OF_DEFAULT, offsets, 8, 31);
        matchLengths = table(modes >> 2 & 3, ML_DEFAULT, matchLengths, 9, 52);
        Back r = new Back(at, end);
        int l = r.read(literalLengths.log);
        int o = r.read(offsets.log);
        int m = r.read(matchLengths.log);
        int used = 0;
        for (int i = 0; i < n; i++) {
            int code = offsets.symbol[o];
            check(code < 31);
            int value = (1 << code) + r.read(code);
            int c = matchLengths.symbol[m];
            int match = ML_BASE[c] + r.read(ML_BITS[c]);
            c = literalLengths.symbol[l];
            int plain = LL_BASE[c] + r.read(LL_BITS[c]);
            put(text, used, plain);
            used += plain;
            copy(distance(value, plain), match);
            if (i < n - 1) {
                l = literalLengths.next[l] + r.read(literalLengths.bits[l]);
                m = matchLengths.next[m] + r.read(matchLengths.bits[m]);
                o = offsets.next[o] + r.read(offsets.bits[o]);
            }
        }
        check(r.left == 0);
        put(text, used, text.length - used);
    }

    private int distance(int value, int plain) {
        int d;
        if (value > 3) {
            d = value - 3;
            repeated[2] = repeated[1];
            repeated[1] = repeated[0];
        } else {
            int k = plain == 0 ? value : value - 1;
            if (k == 0) {
                return repeated[0];
            }
            d = k == 3 ? repeated[0] - 1 : repeated[k];
            if (k > 1) {
                repeated[2] = repeated[1];
            }
            repeated[1] = repeated[0];
        }
        repeated[0] = d;
        return d;
    }

    private void copy(int distance, int length) throws IOException {
        check(distance > 0 && distance <= size);
        room(length);
        for (int i = 0; i < length; i++) {
            out[size] = out[size - distance];
            size++;
        }
    }

    // ---------------------------------------------------------------- tables

    private Table table(int mode, Table standard, Table before, int maxLog, int maxSymbol) throws IOException {
        if (mode == 0) {
            return standard;
        }
        if (mode == 1) {
            int s = Bytes.u8(in, at++);
            check(s <= maxSymbol);
            return new Table(0, new byte[]{(byte) s}, new byte[1], new int[1]);
        }
        if (mode == 3) {
            check(before != null);
            return before;
        }
        long place = at * 8L;
        int log = (int) forward(place, 4) + 5;
        place += 4;
        check(log <= maxLog);
        int[] share = new int[256];
        int left = 1 << log;
        int s = 0;
        while (left > 0) {
            check(s <= maxSymbol);
            int width = top(left + 1) + 1;
            int v = (int) forward(place, width);
            int low = (1 << width - 1) - 1;
            int border = (1 << width) - 1 - (left + 1);
            if ((v & low) < border) {
                place += width - 1;
                v &= low;
            } else {
                place += width;
                v -= v > low ? border : 0;
            }
            int p = v - 1;
            left -= Math.abs(p);
            share[s++] = p;
            if (p == 0) {
                int more;
                do {
                    more = (int) forward(place, 2);
                    place += 2;
                    s += more;
                    check(s <= maxSymbol + 1);
                } while (more == 3);
            }
        }
        check(left == 0);
        at = (int) ((place + 7) / 8);
        return Table.of(share, s, log);
    }

    private long forward(long bit, int n) {
        long v = 0;
        for (int i = 0; i < 4 && bit / 8 + i < in.length; i++) {
            v |= (long) Bytes.u8(in, (int) (bit / 8) + i) << 8 * i;
        }
        return v >> bit % 8 & (1L << n) - 1;
    }

    private record Table(int log, byte[] symbol, byte[] bits, int[] next) {

        static Table of(int[] share, int count, int log) {
            int size = 1 << log;
            Table t = new Table(log, new byte[size], new byte[size], new int[size]);
            int[] state = new int[256];
            int high = size;
            for (int s = 0; s < count; s++) {
                if (share[s] == -1) {
                    t.symbol[--high] = (byte) s;
                    state[s] = 1;
                } else {
                    state[s] = share[s];
                }
            }
            int step = (size >> 1) + (size >> 3) + 3;
            int place = 0;
            for (int s = 0; s < count; s++) {
                for (int i = 0; i < share[s]; i++) {
                    t.symbol[place] = (byte) s;
                    do {
                        place = place + step & size - 1;
                    } while (place >= high);
                }
            }
            for (int i = 0; i < size; i++) {
                int x = state[t.symbol[i]]++;
                t.bits[i] = (byte) (log - top(x));
                t.next[i] = (x << t.bits[i]) - size;
            }
            return t;
        }
    }

    /** Bits that are read from the end to the beginning. */
    private final class Back {
        private final int from;
        private int left;

        Back(int from, int to) throws IOException {
            check(to > from && in[to - 1] != 0);
            this.from = from;
            left = (to - from) * 8 - 8 + top(Bytes.u8(in, to - 1));
        }

        int read(int n) {
            int v = peek(n);
            left -= n;
            return v;
        }

        int peek(int n) {
            if (n == 0) {
                return 0;
            }
            int low = left - n;
            if (left <= 0) {
                return 0;
            }
            int skip = Math.max(0, -low);                      // before the beginning there are only zeros
            long v = 0;
            int first = Math.max(0, low);
            for (int i = 0; i < 5 && from + first / 8 + i < in.length; i++) {
                v |= (long) Bytes.u8(in, from + first / 8 + i) << 8 * i;
            }
            return (int) ((v >> first % 8 & (1L << n - skip) - 1) << skip);
        }
    }
}
