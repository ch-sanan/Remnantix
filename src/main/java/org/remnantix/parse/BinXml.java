package org.remnantix.parse;

import static org.remnantix.core.Bytes.i32;
import static org.remnantix.core.Bytes.i64;
import static org.remnantix.core.Bytes.u16;
import static org.remnantix.core.Bytes.u32;
import static org.remnantix.core.Bytes.u8;

import java.nio.charset.Charset;
import java.time.DateTimeException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.remnantix.core.Bytes;

/**
 * Decodes the content of events. Windows stores an event as a template plus a list of values; a template is
 * compiled once per chunk, after which an event costs only the decoding of its own values.
 *
 * <p>Field names: children of System by name, attributes as Element@Attribute, {@code <Data Name="x">} as x.
 */
final class BinXml {

    /** The event is damaged; the caller counts it and carries on. */
    static final class Damaged extends RuntimeException {
        private static final long serialVersionUID = 1L;

        Damaged(String message) {
            super(message, null, false, false);
        }
    }

    private static final int MAX_DEPTH = 24;
    private static final int MAX_WORK = 20_000;
    private static final int MAX_TEXT = 4 << 20;
    private static final Charset ANSI = Charset.forName("windows-1252");
    private static final Map<String, String> ENTITIES = Map.of("amp", "&", "lt", "<", "gt", ">", "quot", "\"", "apos", "'");

    /** A field whose text is made of fixed strings and numbers of values. */
    private record Field(String key, List<Object> pieces) {
    }

    private record Template(List<Field> fields, int size) {
    }

    private final byte[] d;
    private final Map<Integer, String> names = new HashMap<>();
    private final Map<Integer, Template> templates = new HashMap<>();
    private int pos;
    private int work;
    private int room;

    /** Names and templates are addressed inside one chunk, so each chunk needs its own decoder. */
    BinXml(byte[] chunk) {
        d = chunk;
    }

    Map<String, String> decode(int from, int to) {
        work = MAX_WORK;
        room = MAX_TEXT;
        try {
            return fragment(from, to, 0);
        } catch (IndexOutOfBoundsException e) {
            throw new Damaged("event points outside its chunk");
        }
    }

    private Map<String, String> fragment(int from, int to, int depth) {
        pos = from;
        if (pos < to && d[pos] == 0x0F) {
            pos += 4;
        }
        if (pos >= to) {
            return new LinkedHashMap<>();
        }
        if ((d[pos] & 0xBF) == 0x0C) {
            return instance(to, depth);
        }
        Map<String, String> out = new LinkedHashMap<>();
        for (Field f : compile(to, true)) {
            StringBuilder text = new StringBuilder();
            f.pieces.forEach(p -> text.append(p instanceof String ? p : ""));
            out.put(f.key, text.toString());
        }
        return out;
    }

    private String name(int at) {
        String s = names.get(at);
        int n = u16(d, at + 6);
        if (s == null) {
            s = Bytes.utf16(d, at + 8, 2 * n);
            names.put(at, s);
        }
        if (at == pos) {                                       // stored here, at its first use
            pos = at + 10 + 2 * n;
        }
        return s;
    }

    private int offset(int at) {
        long v = u32(d, at);
        if (v + 8 > d.length) {
            throw new Damaged("offset outside the chunk");
        }
        return (int) v;
    }

    private List<Object> pieces(int end) {
        List<Object> out = new ArrayList<>(2);
        while (pos < end) {
            int token = d[pos] & 0xBF;
            if (token == 0x05) {
                int n = u16(d, pos + 2);
                out.add(Bytes.utf16(d, pos + 4, 2 * n));
                pos += 4 + 2 * n;
            } else if (token == 0x0D || token == 0x0E) {
                out.add(u16(d, pos + 1));
                pos += 4;
            } else if (token == 0x07) {
                int n = u16(d, pos + 1);
                out.add(Bytes.utf16(d, pos + 3, 2 * n));
                pos += 3 + 2 * n;
            } else if (token == 0x08) {
                out.add(String.valueOf((char) u16(d, pos + 1)));
                pos += 3;
            } else if (token == 0x09) {
                int at = offset(pos + 1);
                pos += 5;
                String n = name(at);
                out.add(ENTITIES.getOrDefault(n, "&" + n + ";"));
            } else {
                break;
            }
        }
        return out;
    }

    private List<Field> compile(int end, boolean top) {
        List<Field> out = new ArrayList<>();
        List<String> stack = new ArrayList<>();
        int unnamed = 0;
        while (pos < end) {
            int token = d[pos] & 0xBF;
            if (token == 0x00) {
                pos++;
                break;
            } else if (token == 0x0F) {
                pos += 4;
            } else if (token == 0x01) {
                boolean more = (d[pos] & 0x40) != 0;
                int at = offset(pos + 7);
                pos += 11;
                String name = name(at);
                Map<String, List<Object>> attributes = new LinkedHashMap<>();
                if (more) {
                    int stop = (int) Math.min(end, pos + 4 + u32(d, pos));
                    pos += 4;
                    while (pos < stop && (d[pos] & 0xBF) == 0x06) {
                        int a = offset(pos + 1);
                        pos += 5;
                        String attribute = name(a);
                        attributes.put(attribute, pieces(stop));
                    }
                    pos = Math.max(pos, stop);
                }
                String key = name;
                if (name.equals("Data")) {
                    List<Object> label = attributes.get("Name");
                    if (label != null && !label.isEmpty() && label.stream().allMatch(String.class::isInstance)) {
                        key = String.join("", label.stream().map(String.class::cast).toList());
                    } else {
                        key = "Data" + ++unnamed;
                    }
                } else if (name.equals("Channel") && stack.contains("System")) {
                    key = "System/Channel";                    // event 104 has a Channel element of its own
                } else {
                    attributes.forEach((a, p) -> {
                        if (!a.equals("xmlns")) {
                            out.add(new Field(name + "@" + a, p));
                        }
                    });
                }
                if (stack.size() > MAX_DEPTH) {
                    throw new Damaged("elements nested too deeply");
                }
                if (pos < end && d[pos] == 0x03) {
                    pos++;
                    continue;
                }
                stack.add(name);
                if (pos < end && d[pos] == 0x02) {
                    pos++;
                }
                List<Object> p = pieces(end);
                if (!p.isEmpty()) {
                    out.add(new Field(key, p));
                }
            } else if (token == 0x04) {
                pos++;
                if (!stack.isEmpty()) {
                    stack.remove(stack.size() - 1);
                }
            } else if (token == 0x0C && top) {
                instance(end, 0).forEach((k, v) -> out.add(new Field(k, List.of(v))));
            } else if (token == 0x05 || token >= 0x07 && token <= 0x09 || token == 0x0D || token == 0x0E) {
                out.add(new Field(stack.isEmpty() ? "text" : stack.get(stack.size() - 1), pieces(end)));
            } else {
                throw new Damaged("unexpected token");
            }
            if (--work < 0) {
                throw new Damaged("event too complex");
            }
        }
        return out;
    }

    private Map<String, String> instance(int end, int depth) {
        if (depth > MAX_DEPTH) {
            throw new Damaged("templates nested too deeply");
        }
        int at = offset(pos + 6);
        pos += 10;
        int here = pos;
        Template t = templates.get(at);
        if (t == null) {
            long size = u32(d, at + 20);
            if (at + 24 + size > d.length) {
                throw new Damaged("template outside the chunk");
            }
            pos = at + 24;
            t = new Template(compile(at + 24 + (int) size, false), (int) size);
            templates.put(at, t);
        }
        pos = at == here ? here + 24 + t.size : here;
        long count = u32(d, pos);
        pos += 4;
        if (count > 4096 || pos + 4 * count > end) {
            throw new Damaged("bad number of values");
        }
        int n = (int) count;
        int[] start = new int[n + 1];
        int table = pos;
        start[0] = pos + 4 * n;
        for (int i = 0; i < n; i++) {
            start[i + 1] = start[i] + u16(d, table + 4 * i);
        }
        if (start[n] > end) {
            throw new Damaged("values run past the event");
        }
        Map<String, String> out = new LinkedHashMap<>();
        for (Field f : t.fields) {
            if (--work < 0) {
                throw new Damaged("event too complex");
            }
            StringBuilder text = new StringBuilder();
            for (Object p : f.pieces) {
                if (p instanceof String s) {
                    text.append(s);
                } else if ((Integer) p < n) {
                    int i = (Integer) p;
                    int type = u8(d, table + 4 * i + 2);
                    if (type == 0x21) {
                        out.putAll(fragment(start[i], start[i + 1], depth + 1));
                    } else {
                        text.append(value(type, start[i], start[i + 1] - start[i]));
                        room -= start[i + 1] - start[i];
                        if (room < 0) {
                            throw new Damaged("event too large");
                        }
                    }
                }
            }
            String old = out.get(f.key);
            if (old == null || old.isEmpty()) {
                out.put(f.key, text.toString());
            }
        }
        pos = start[n];
        return out;
    }

    // ---------------------------------------------------------------- values

    private String value(int type, int at, int n) {
        if (n == 0 || type == 0) {
            return "";
        }
        if ((type & 0x80) != 0) {
            return array(type, at, n);
        }
        switch (type) {
            case 1:
                return trim(Bytes.utf16(d, at, n));
            case 2:
                return trim(new String(d, at, n, ANSI));
            case 3:
                return String.valueOf(d[at]);
            case 4:
                return String.valueOf(u8(d, at));
            case 5:
                return n < 2 ? hex(at, n) : String.valueOf((short) u16(d, at));
            case 6:
                return n < 2 ? hex(at, n) : String.valueOf(u16(d, at));
            case 7:
                return n < 4 ? hex(at, n) : String.valueOf(i32(d, at));
            case 8:
                return n < 4 ? hex(at, n) : String.valueOf(u32(d, at));
            case 9:
                return n < 8 ? hex(at, n) : String.valueOf(i64(d, at));
            case 10:
                return n < 8 ? hex(at, n) : Long.toUnsignedString(i64(d, at));
            case 11:
                return n < 4 ? hex(at, n) : String.valueOf(Float.intBitsToFloat(i32(d, at)));
            case 12:
                return n < 8 ? hex(at, n) : String.valueOf(Double.longBitsToDouble(i64(d, at)));
            case 13:
                return Bytes.isZero(d, at, at + n) ? "false" : "true";
            case 15:
                return n < 16 ? hex(at, n) : guid(at);
            case 16, 20, 21:
                return n > 8 ? hex(at, n) : number(at, n);
            case 17:
                return n < 8 ? hex(at, n) : filetime(i64(d, at));
            case 18:
                return n < 16 ? hex(at, n) : String.format("%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", u16(d, at), u16(d, at + 2),
                        u16(d, at + 6), u16(d, at + 8), u16(d, at + 10), u16(d, at + 12), u16(d, at + 14));
            case 19:
                return sid(at, n);
            default:
                return hex(at, n);
        }
    }

    private String array(int type, int at, int n) {
        if (type == 0x81) {
            return String.join(", ", java.util.Arrays.stream(Bytes.utf16(d, at, n).split("\0")).filter(s -> !s.isEmpty()).toList());
        }
        int size = switch (type) {
            case 0x83, 0x84 -> 1;
            case 0x85, 0x86 -> 2;
            case 0x87, 0x88, 0x94 -> 4;
            case 0x89, 0x8A, 0x91, 0x95 -> 8;
            case 0x8F -> 16;
            default -> 0;
        };
        if (size == 0) {
            return hex(at, n);
        }
        List<String> parts = new ArrayList<>();
        for (int i = 0; i + size <= n && parts.size() < 256; i += size) {
            parts.add(value(type & 0x7F, at + i, size));
        }
        return String.join(", ", parts);
    }

    private static String trim(String s) {
        int n = s.length();
        while (n > 0 && s.charAt(n - 1) == 0) {
            n--;
        }
        return s.substring(0, n);
    }

    private String hex(int at, int n) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < Math.min(n, 256); i++) {
            b.append(String.format("%02x", d[at + i]));
        }
        return b.toString();
    }

    private String number(int at, int n) {
        long v = 0;
        for (int i = n - 1; i >= 0; i--) {
            v = v << 8 | u8(d, at + i);
        }
        return "0x" + Long.toHexString(v);
    }

    private String guid(int at) {
        StringBuilder b = new StringBuilder(String.format("{%08X-%04X-%04X-", i32(d, at), u16(d, at + 4), u16(d, at + 6)));
        for (int i = 8; i < 16; i++) {
            b.append(String.format(i == 10 ? "-%02X" : "%02X", d[at + i]));
        }
        return b.append('}').toString();
    }

    private String sid(int at, int n) {
        if (n < 8 || n < 8 + 4 * u8(d, at + 1)) {
            return hex(at, n);
        }
        long authority = 0;
        for (int i = 2; i < 8; i++) {
            authority = authority << 8 | u8(d, at + i);
        }
        StringBuilder b = new StringBuilder("S-" + u8(d, at) + "-" + authority);
        for (int i = 0; i < u8(d, at + 1); i++) {
            b.append('-').append(u32(d, at + 8 + 4 * i));
        }
        return b.toString();
    }

    private static String filetime(long ticks) {
        try {
            return Instant.ofEpochSecond(ticks / Bytes.TICKS - Bytes.EPOCH, ticks % Bytes.TICKS * 100).toString();
        } catch (DateTimeException e) {
            return String.valueOf(ticks);
        }
    }
}
