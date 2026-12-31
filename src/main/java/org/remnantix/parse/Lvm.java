package org.remnantix.parse;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.remnantix.core.ByteSource;
import org.remnantix.core.Bytes;

/** Finds the volumes inside a Linux LVM partition. Red Hat, Rocky and Alma Linux put their XFS file system there. */
public final class Lvm {

    private static final Pattern NUMBER = Pattern.compile("(\\w+)\\s*=\\s*(\\d+)");
    private static final Pattern STRIPE = Pattern.compile("stripes\\s*=\\s*\\[\\s*\"(\\w+)\"\\s*,\\s*(\\d+)");

    private Lvm() {
    }

    /** Volumes by name; null when this is not LVM. A volume that needs another disk is left out and named in {@code problems}. */
    public static Map<String, ByteSource> volumes(ByteSource disk, List<String> problems) throws IOException {
        byte[] b = disk.readAll(4 * 512 + 512);
        int label = -1;
        for (int i = 0; i + 1024 <= b.length && i < 4 * 512; i += 512) {
            if (Bytes.is(b, i, "LABELONE") && Bytes.is(b, i + 24, "LVM2 001")) {
                label = i;
                break;
            }
        }
        if (label < 0) {
            return null;
        }
        int at = label + Bytes.i32(b, label + 20) + 40;
        while (at + 32 < b.length && Bytes.i64(b, at) != 0) {
            at += 16;                                          // places of the data
        }
        at += 16;
        String id = new String(b, label + Bytes.i32(b, label + 20), 32, StandardCharsets.US_ASCII);
        long area = at + 16 <= b.length ? Bytes.i64(b, at) : 0;
        byte[] head = new byte[512];
        if (area == 0 || disk.read(area, head, 512) < 512 || !Bytes.is(head, 4, " LVM2 x[5A%r0N*>")) {
            throw new IOException("the description of its volumes was not found");
        }
        long length = Bytes.i64(head, 32);
        long from = Bytes.i64(head, 40);
        long size = Bytes.i64(head, 48);
        if (size <= 0 || size > 16 << 20 || from < 512 || from >= length) {
            throw new IOException("the description of its volumes is damaged");
        }
        byte[] text = new byte[(int) size];
        int first = (int) Math.min(size, length - from);
        disk.read(area + from, text, first);
        if (first < size) {                                    // the area is written round and round
            byte[] rest = new byte[(int) size - first];
            disk.read(area + 512, rest, rest.length);
            System.arraycopy(rest, 0, text, first, rest.length);
        }
        return volumes(disk, new String(text, StandardCharsets.UTF_8), id, problems);
    }

    private static Map<String, ByteSource> volumes(ByteSource disk, String text, String id, List<String> problems) {
        Map<String, ByteSource> out = new LinkedHashMap<>();
        Map<String, Long> group = numbers(text.substring(0, Math.max(0, text.indexOf("physical_volumes"))));
        long extent = group.getOrDefault("extent_size", 0L) * 512;
        String own = null;
        long start = 0;
        for (Map.Entry<String, String> p : blocks(section(text, "physical_volumes")).entrySet()) {
            if (p.getValue().replace("-", "").contains(id)) {
                own = p.getKey();
                start = numbers(p.getValue()).getOrDefault("pe_start", 0L) * 512;
            }
        }
        for (Map.Entry<String, String> v : blocks(section(text, "logical_volumes")).entrySet()) {
            List<OwnDisk.Piece> pieces = new ArrayList<>();
            long total = 0;
            boolean whole = own != null && extent > 0;
            for (Map.Entry<String, String> s : blocks(v.getValue()).entrySet()) {
                Matcher m = STRIPE.matcher(s.getValue());
                if (!s.getKey().startsWith("segment")) {
                    continue;
                }
                Map<String, Long> n = numbers(s.getValue());
                long count = n.getOrDefault("extent_count", 0L) * extent;
                if (n.getOrDefault("stripe_count", 0L) != 1 || !m.find() || !m.group(1).equals(own)) {
                    whole = false;
                    break;
                }
                pieces.add(new OwnDisk.Piece(n.getOrDefault("start_extent", 0L) * extent, count, start + Long.parseLong(m.group(2)) * extent, null));
                total += count;
            }
            if (whole && total > 0) {
                out.put(v.getKey(), OwnDisk.pieces(disk, pieces, total));
            } else {
                problems.add(v.getKey());
            }
        }
        return out;
    }

    private static Map<String, Long> numbers(String text) {
        Map<String, Long> out = new LinkedHashMap<>();
        Matcher m = NUMBER.matcher(text);
        while (m.find()) {
            if (m.group(2).length() < 19) {
                out.putIfAbsent(m.group(1), Long.parseLong(m.group(2)));
            }
        }
        return out;
    }

    private static String section(String text, String name) {
        return blocks(text).values().stream().map(b -> blocks(b).get(name)).filter(java.util.Objects::nonNull).findFirst().orElse("");
    }

    /** The parts of the text that have a name and stand in curly brackets. */
    private static Map<String, String> blocks(String text) {
        Map<String, String> out = new LinkedHashMap<>();
        int depth = 0;
        int begin = 0;
        String name = "";
        int word = 0;
        boolean quoted = false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '"' && (i == 0 || text.charAt(i - 1) != '\\')) {
                quoted = !quoted;
            } else if (!quoted && c == '#') {
                i = text.indexOf('\n', i);
                if (i < 0) {
                    break;
                }
                word = depth == 0 ? i + 1 : word;
            } else if (!quoted && c == '\n' && depth == 0 && !text.substring(word, i).isBlank()) {
                word = i + 1;
            } else if (!quoted && c == '{' && depth++ == 0) {
                name = text.substring(word, i).strip();
                begin = i + 1;
            } else if (!quoted && c == '}' && depth > 0 && --depth == 0) {
                out.put(name, text.substring(begin, i));
                word = i + 1;
            }
        }
        return out;
    }
}
