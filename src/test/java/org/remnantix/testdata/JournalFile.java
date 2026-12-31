package org.remnantix.testdata;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Writes a file of the systemd journal, in the old layout with Bob Jenkins' checksum. */
public final class JournalFile {

    /** How the entries get their numbers: the next number, whatever file it goes into. */
    public static final class Numbers {
        public long next = 1;
    }

    private static final int HEAD = 272;
    private final ByteArrayOutputStream body = new ByteArrayOutputStream();
    private final Map<String, Long> known = new HashMap<>();
    private final List<Long> entries = new ArrayList<>();
    /** How far the clock is behind; the time since the start is not touched by it. */
    public double behind;
    private final Numbers numbers;
    private long first;
    private int hidden;

    public JournalFile(Numbers numbers) {
        this.numbers = numbers;
    }

    private static ByteBuffer object(int type, int size) {
        return ByteBuffer.allocate(size + 7 & ~7).order(ByteOrder.LITTLE_ENDIAN).put(0, (byte) type).putLong(8, size);
    }

    private long write(ByteBuffer b) {
        long at = HEAD + body.size();
        body.writeBytes(b.array());
        return at;
    }

    private long data(String text) {
        return known.computeIfAbsent(text, t -> {
            byte[] b = t.getBytes(StandardCharsets.UTF_8);
            return write(object(1, 64 + b.length).putLong(16, jenkins(b)).put(64, b));
        });
    }

    /** The checksum, written a second time in another way than in the extension. */
    private static long jenkins(byte[] k) {
        long mask = 0xFFFFFFFFL;
        long a = 0xdeadbeefL + k.length & mask;
        long b = a;
        long c = a;
        int at = 0;
        while (k.length - at > 12) {
            a = a + word(k, at) & mask;
            b = b + word(k, at + 4) & mask;
            c = c + word(k, at + 8) & mask;
            a = (a - c & mask) ^ turn(c, 4);
            c = c + b & mask;
            b = (b - a & mask) ^ turn(a, 6);
            a = a + c & mask;
            c = (c - b & mask) ^ turn(b, 8);
            b = b + a & mask;
            a = (a - c & mask) ^ turn(c, 16);
            c = c + b & mask;
            b = (b - a & mask) ^ turn(a, 19);
            a = a + c & mask;
            c = (c - b & mask) ^ turn(b, 4);
            b = b + a & mask;
            at += 12;
        }
        a = a + word(k, at) & mask;
        b = b + word(k, at + 4) & mask;
        c = c + word(k, at + 8) & mask;
        c = (c ^ b) - turn(b, 14) & mask;
        a = (a ^ c) - turn(c, 11) & mask;
        b = (b ^ a) - turn(a, 25) & mask;
        c = (c ^ b) - turn(b, 16) & mask;
        a = (a ^ c) - turn(c, 4) & mask;
        b = (b ^ a) - turn(a, 14) & mask;
        c = (c ^ b) - turn(b, 24) & mask;
        return c << 32 | b;
    }

    private static long word(byte[] k, int at) {
        long w = 0;
        for (int i = 3; i >= 0; i--) {
            w = w << 8 | (at + i < k.length ? k[at + i] & 0xFF : 0);
        }
        return w;
    }

    private static long turn(long x, int by) {
        return (x << by | x >>> 32 - by) & 0xFFFFFFFFL;
    }

    /** @param started when the computer was started; also identifies this start */
    public JournalFile add(double time, double started, String program, String message, String... more) {
        List<Long> parts = new ArrayList<>(List.of(data("MESSAGE=" + message), data("SYSLOG_IDENTIFIER=" + program)));
        for (String m : more) {
            parts.add(data(m));
        }
        ByteBuffer b = object(3, 64 + 16 * parts.size());
        first = first == 0 ? numbers.next : first;
        b.putLong(16, numbers.next++).putLong(24, (long) ((time - behind) * 1e6)).putLong(32, (long) ((time - started) * 1e6)).putLong(40, (long) started).putLong(48, 7);
        for (int i = 0; i < parts.size(); i++) {
            b.putLong(64 + 16 * i, parts.get(i));
        }
        entries.add(write(b));
        return this;
    }

    /** Takes the newest entry out of the list, so that journalctl does not show it. */
    public JournalFile hide() {
        entries.remove(entries.size() - 1);
        hidden++;
        return this;
    }

    public byte[] build() {
        ByteBuffer list = object(6, 24 + 8 * entries.size());
        for (int i = 0; i < entries.size(); i++) {
            list.putLong(24 + 8 * i, entries.get(i));
        }
        long contents = write(list);
        ByteBuffer h = ByteBuffer.allocate(HEAD + body.size()).order(ByteOrder.LITTLE_ENDIAN);
        h.put(0, "LPKSHHRH".getBytes(StandardCharsets.US_ASCII)).putLong(72, 99).putLong(88, HEAD).putLong(96, body.size());
        h.putLong(152, entries.size() + hidden).putLong(160, numbers.next - 1).putLong(168, first).putLong(176, contents);
        return h.put(HEAD, body.toByteArray()).array();
    }
}
