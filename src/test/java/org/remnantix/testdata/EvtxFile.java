package org.remnantix.testdata;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.CRC32;

/** Writes Windows event logs with valid templates, numbering and checksums. */
public final class EvtxFile {

    private static final int CHUNK = 65536;

    /** @param number record number, or 0 for the next one */
    public record Event(double time, int id, String provider, String channel, Map<String, String> fields, long number, String computer) {
    }

    private final List<Event> events = new ArrayList<>();
    private boolean dirty;
    private long next;
    private String computer = "PC01";

    public EvtxFile add(double time, int id, String provider, String channel, String... fields) {
        return add(0, time, id, provider, channel, fields);
    }

    public EvtxFile add(long number, double time, int id, String provider, String channel, String... fields) {
        Map<String, String> f = new LinkedHashMap<>();
        for (int i = 0; i < fields.length; i += 2) {
            f.put(fields[i], fields[i + 1]);
        }
        events.add(new Event(time, id, provider, channel, f, number, computer));
        return this;
    }

    /** Routine events, one a minute. */
    public EvtxFile routine(String channel, int count, double start) {
        for (int i = 0; i < count; i++) {
            add(start + 60 * i, channel.equals("Security") ? 4624 : 7036, "Provider-X", channel, "param1", "service " + i);
        }
        return this;
    }

    public EvtxFile remove(int from, int to) {
        long number = 0;
        for (int i = 0; i < events.size(); i++) {              // fix the numbers first
            Event e = events.get(i);
            number = e.number > 0 ? e.number : number + 1;
            events.set(i, new Event(e.time, e.id, e.provider, e.channel, e.fields, number, e.computer));
        }
        events.subList(from, to).clear();
        return this;
    }

    public EvtxFile computer(String name) {
        computer = name;
        return this;
    }

    public EvtxFile dirty() {
        dirty = true;
        return this;
    }

    public EvtxFile next(long number) {
        next = number;
        return this;
    }

    public byte[] build() {
        List<byte[]> chunks = new ArrayList<>();
        ByteBuffer chunk = le(CHUNK).position(512);
        Map<String, Integer> templates = new HashMap<>();
        long first = 0;
        long last = 0;
        int lastAt = 512;
        long number = 0;
        for (Event e : events) {
            number = e.number > 0 ? e.number : number + 1;
            byte[] record;
            while (true) {
                String key = e.provider + e.fields.keySet();
                int at = chunk.position();
                Integer known = templates.get(key);
                record = record(e, number, at, known);
                if (at + record.length <= CHUNK) {
                    templates.putIfAbsent(key, at + 24 + 4 + 10);
                    break;
                }
                chunks.add(close(chunk, first, last, lastAt));
                chunk = le(CHUNK).position(512);
                templates.clear();
                first = 0;
            }
            first = first == 0 ? number : first;
            last = number;
            lastAt = chunk.position();
            chunk.put(record);
        }
        if (first > 0) {
            chunks.add(close(chunk, first, last, lastAt));
        }
        ByteBuffer head = le(4096);
        head.put("ElfFile\0".getBytes(StandardCharsets.US_ASCII)).putLong(0).putLong(Math.max(0, chunks.size() - 1)).putLong(next > 0 ? next : number + 1);
        head.putInt(128).putShort((short) 1).putShort((short) 3).putShort((short) 4096).putShort((short) chunks.size());
        head.putInt(120, dirty ? 1 : 0).putInt(124, crc(head.array(), 0, 120));
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(head.array());
        chunks.forEach(out::writeBytes);
        return out.toByteArray();
    }

    private static byte[] close(ByteBuffer c, long first, long last, int lastAt) {
        int used = c.position();
        c.position(0);
        c.put("ElfChnk\0".getBytes(StandardCharsets.US_ASCII)).putLong(first).putLong(last).putLong(first).putLong(last).putInt(128).putInt(lastAt)
                .putInt(used).putInt(crc(c.array(), 512, used - 512));
        return repair(c.array(), 0);
    }

    /** Sets both checksums of a chunk again, as a careful attacker does. */
    public static byte[] repair(byte[] b, int chunk) {
        ByteBuffer c = ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN);
        int used = c.getInt(chunk + 48);
        c.putInt(chunk + 52, crc(b, chunk + 512, used - 512));
        CRC32 crc = new CRC32();
        crc.update(b, chunk, 120);
        crc.update(b, chunk + 128, 384);
        c.putInt(chunk + 124, (int) crc.getValue());
        return b;
    }

    /** Hides one event the way eventlogedit does: the event before it is stretched over it. */
    public static byte[] hide(byte[] log, int index) {
        ByteBuffer b = ByteBuffer.wrap(log).order(ByteOrder.LITTLE_ENDIAN);
        int at = 4096 + 512;
        for (int i = 1; i < index; i++) {
            at += b.getInt(at + 4);
        }
        int size = b.getInt(at + 4);
        int hidden = b.getInt(at + size + 4);
        b.putInt(at + 4, size + hidden).putInt(at + size + hidden - 4, size + hidden);
        int used = b.getInt(4096 + 48);
        for (int r = at + size + hidden; r < 4096 + used; r += b.getInt(r + 4)) {
            b.putLong(r + 8, b.getLong(r + 8) - 1);            // the following events close the gap
        }
        b.putLong(24, b.getLong(24) - 1).putInt(124, crc(log, 0, 120));
        return repair(log, 4096);
    }

    private static int crc(byte[] b, int at, int n) {
        CRC32 c = new CRC32();
        c.update(b, at, n);
        return (int) c.getValue();
    }

    private static byte[] record(Event e, long number, int at, Integer known) {
        List<byte[]> values = new ArrayList<>();
        for (String s : List.of(String.valueOf(e.id), String.valueOf(number), e.channel, e.computer)) {
            values.add(utf16(s));
        }
        values.add(le(8).putLong(NtfsDisk.ticks(e.time)).array());
        e.fields.values().forEach(v -> values.add(utf16(v)));
        Out body = new Out(at + 24);
        body.bytes(0x0F, 1, 1, 0).bytes(0x0C, 1).i32(7);
        if (known != null) {
            body.i32(known);
        } else {
            int here = at + 24 + 4 + 10;
            body.i32(here).i32(0);
            for (int i = 0; i < 16; i++) {
                body.bytes(i);
            }
            byte[] definition = template(here + 24, e.provider, e.fields.keySet().toArray(String[]::new));
            body.i32(definition.length).raw(definition);
        }
        body.i32(values.size());
        for (int i = 0; i < values.size(); i++) {
            body.i16(values.get(i).length).bytes(i == 4 ? 0x11 : 1, 0);
        }
        values.forEach(body::raw);
        body.bytes(0);
        while ((body.size() + 28) % 8 != 0) {
            body.bytes(0);
        }
        int size = 24 + body.size() + 4;
        ByteBuffer r = le(size);
        r.putInt(0x00002A2A).putInt(size).putLong(number).putLong(NtfsDisk.ticks(e.time)).put(body.toByteArray()).putInt(size);
        return r.array();
    }

    private static byte[] template(int start, String provider, String[] fields) {
        Out o = new Out(start);
        o.bytes(0x0F, 1, 1, 0);
        o.element("Event", new String[]{"xmlns", "http://schemas.microsoft.com/win/2004/08/events/event"}, () -> {
            o.element("System", new String[0], () -> {
                o.element("Provider", new String[]{"Name", provider}, () -> { });
                String[] tags = {"EventID", "EventRecordID", "Channel", "Computer"};
                for (int i = 0; i < tags.length; i++) {
                    int value = i;
                    o.element(tags[i], new String[0], () -> o.bytes(0x0D).i16(value).bytes(1));
                }
                o.created();
            });
            o.element("EventData", new String[0], () -> {
                for (int i = 0; i < fields.length; i++) {
                    int value = 5 + i;
                    o.element("Data", new String[]{"Name", fields[i]}, () -> o.bytes(0x0D).i16(value).bytes(1));
                }
            });
        });
        return o.bytes(0).toByteArray();
    }

    private static byte[] utf16(String s) {
        return s.getBytes(StandardCharsets.UTF_16LE);
    }

    private static ByteBuffer le(int size) {
        return ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN);
    }

    /** BinXML under construction; names are stored at their first use and addressed inside the chunk. */
    private static final class Out {
        private byte[] b = new byte[1024];
        private int n;
        private final int start;

        Out(int start) {
            this.start = start;
        }

        int size() {
            return n;
        }

        byte[] toByteArray() {
            return Arrays.copyOf(b, n);
        }

        Out raw(byte[] v) {
            if (n + v.length > b.length) {
                b = Arrays.copyOf(b, 2 * (n + v.length));
            }
            System.arraycopy(v, 0, b, n, v.length);
            n += v.length;
            return this;
        }

        Out bytes(int... v) {
            byte[] r = new byte[v.length];
            for (int i = 0; i < v.length; i++) {
                r[i] = (byte) v[i];
            }
            return raw(r);
        }

        Out i16(int v) {
            return bytes(v, v >> 8);
        }

        Out i32(int v) {
            return bytes(v, v >> 8, v >> 16, v >> 24);
        }

        private void patch(int at, int v) {
            for (int i = 0; i < 4; i++) {
                b[at + i] = (byte) (v >> 8 * i);
            }
        }

        private void name(String s) {
            i32(start + n + 4).i32(0).i16(0).i16(s.length()).raw(utf16(s)).i16(0);
        }

        void element(String tag, String[] attributes, Runnable content) {
            bytes(attributes.length > 0 ? 0x41 : 1).i16(0xFFFF).i32(0);
            int size = n - 4;
            name(tag);
            if (attributes.length > 0) {
                i32(0);
                int list = n - 4;
                for (int i = 0; i < attributes.length; i += 2) {
                    bytes(i + 2 < attributes.length ? 0x46 : 6);
                    name(attributes[i]);
                    bytes(5, 1).i16(attributes[i + 1].length()).raw(utf16(attributes[i + 1]));
                }
                patch(list, n - list - 4);
            }
            bytes(2);
            content.run();
            bytes(4);
            patch(size, n - size - 4);
        }

        void created() {
            bytes(0x41).i16(0xFFFF).i32(0);
            int size = n - 4;
            name("TimeCreated");
            i32(0);
            int list = n - 4;
            bytes(6);
            name("SystemTime");
            bytes(0x0D).i16(4).bytes(0x11);
            patch(list, n - list - 4);
            bytes(3);
            patch(size, n - size - 4);
        }
    }
}
