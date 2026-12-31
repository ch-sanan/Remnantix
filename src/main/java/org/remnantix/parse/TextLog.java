package org.remnantix.parse;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.DateTimeException;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BooleanSupplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.remnantix.core.ByteSource;

/** A Linux text log (syslog lines in the old BSD or the new ISO format). */
public final class TextLog {

    private static final int PIECE = 1 << 20;
    private static final int MAX_LINE = 65536;
    private static final int MAX_TEMPLATES = 50_000;
    private static final Pattern ISO = Pattern.compile(
            "(\\d{4})-(\\d\\d)-(\\d\\d)T(\\d\\d):(\\d\\d):(\\d\\d)(\\.\\d{1,9})?(Z|[+-]\\d\\d:?\\d\\d)?\\s+\\S+\\s+(.*)");
    private static final Pattern BSD = Pattern.compile("([A-Z][a-z]{2}) {1,2}(\\d{1,2}) (\\d\\d):(\\d\\d):(\\d\\d)\\s+\\S+\\s+(.*)");
    private static final Pattern PROGRAM = Pattern.compile("([\\w\\-./@()]+?)(?:\\[\\d+\\])?: ?(.*)");
    private static final Pattern BOOT = Pattern.compile("Linux version|Command line:|systemd\\[1\\]: (?:Started|Reached target|Startup)"
            + "|rsyslogd.*(?:start|origin)|Booting|Journal started|systemd-journald.*Runtime"
            + "|PM: (?:suspend|hibernation)|systemd-sleep|Suspending system|returned from sleep", Pattern.CASE_INSENSITIVE);
    private static final List<String> MONTHS = List.of("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec");

    /** A command run through sudo. */
    public record Sudo(int entry, String command) {
    }

    public int size;
    public double[] time = new double[1024];
    public int[] line = new int[1024];
    /** Entries with the same number differ only in digits. */
    public int[] template = new int[1024];
    /** Recognises the same message in another log, see {@link #key}. */
    public long[] key = new long[1024];
    public final List<String> templates = new ArrayList<>();
    /** Lines written while the system starts, goes to sleep or wakes up. */
    public final List<Integer> boots = new ArrayList<>();
    public final List<Sudo> sudo = new ArrayList<>();
    public int zeroRuns;
    public long zeroBytes;
    public long firstZero = -1;
    /** True for the old format, which has neither year nor time zone. */
    public boolean bsd;

    private final Map<String, Integer> known = new HashMap<>();
    private long[] unresolved = new long[1024];
    private int isoLines;
    private int bsdLines;

    private TextLog() {
    }

    /**
     * @param zone      time zone of the system, for lines that do not name one
     * @param reference when the file was last written; gives lines without a year their year
     */
    public static TextLog read(ByteSource s, ZoneId zone, double reference, BooleanSupplier cancelled) throws IOException {
        byte[] head = s.readAll(4096);
        int good = 0;
        int zeros = 0;
        for (byte b : head) {
            good += b >= 32 && b != 127 || b < 0 || b == 9 || b == 10 || b == 13 ? 1 : 0;
            zeros += b == 0 ? 1 : 0;
        }
        if (good * 10 < (head.length - zeros) * 9) {
            return null;                                       // a binary file
        }
        TextLog log = new TextLog();
        byte[] piece = new byte[PIECE];
        byte[] text = new byte[MAX_LINE];
        int used = 0;
        int number = 1;
        long run = 0;
        for (long at = 0; at < s.size() && !cancelled.getAsBoolean(); at += PIECE) {
            int n = s.read(at, piece, PIECE);
            for (int i = 0; i < n; i++) {
                byte b = piece[i];
                if (b == 0) {
                    run++;
                    continue;
                }
                if (run > 0) {
                    log.zeros(run, at + i - run);
                    run = 0;
                }
                if (b == '\n') {
                    log.line(new String(text, 0, used, StandardCharsets.UTF_8), number++, zone);
                    used = 0;
                } else if (used < MAX_LINE) {
                    text[used++] = b;
                }
            }
        }
        if (run > 0) {
            log.zeros(run, s.size() - run);
        }
        if (used > 0) {
            log.line(new String(text, 0, used, StandardCharsets.UTF_8), number, zone);
        }
        log.bsd = log.bsdLines > log.isoLines;
        log.years(zone, reference);
        return log;
    }

    private void zeros(long length, long at) {
        if (length >= 8) {
            zeroRuns++;
            zeroBytes += length;
            firstZero = firstZero < 0 ? at : firstZero;
        }
    }

    private void line(String text, int number, ZoneId zone) {
        double when;
        String rest;
        Matcher m = text.length() > 15 && Character.isDigit(text.charAt(0)) ? ISO.matcher(text) : null;
        long parts = 0;
        if (m != null && m.lookingAt()) {
            try {
                LocalDateTime t = LocalDateTime.of(i(m, 1), i(m, 2), i(m, 3), i(m, 4), i(m, 5), i(m, 6));
                String z = m.group(8);
                ZoneId at = z == null ? zone : z.equals("Z") ? ZoneOffset.UTC : ZoneOffset.of(z);
                when = t.atZone(at).toEpochSecond() + (m.group(7) == null ? 0 : Double.parseDouble("0" + m.group(7)));
            } catch (DateTimeException e) {
                return;
            }
            rest = m.group(9);
            isoLines++;
        } else {
            m = text.length() > 15 && text.charAt(0) >= 'A' && text.charAt(0) <= 'S' ? BSD.matcher(text) : null;
            int month = m != null && m.lookingAt() ? MONTHS.indexOf(m.group(1)) : -1;
            if (month < 0) {
                return;
            }
            parts = (((month + 1L) * 100 + i(m, 2)) * 100 + i(m, 3)) * 10000 + i(m, 4) * 100 + i(m, 5);
            when = Double.NaN;
            rest = m.group(6);
            bsdLines++;
        }
        if (size == time.length) {
            int n = size * 2;
            time = Arrays.copyOf(time, n);
            line = Arrays.copyOf(line, n);
            template = Arrays.copyOf(template, n);
            key = Arrays.copyOf(key, n);
            unresolved = Arrays.copyOf(unresolved, n);
        }
        time[size] = when;
        line[size] = number;
        unresolved[size] = parts;
        Matcher p = PROGRAM.matcher(rest);
        String program = "";
        String message = rest;
        if (p.lookingAt()) {
            program = p.group(1);
            message = p.group(2);
        }
        template[size] = template(program, message);
        key[size] = key(program, message);
        if (BOOT.matcher(rest).find()) {
            boots.add(size);
        }
        int command = program.equals("sudo") ? message.indexOf("COMMAND=") : -1;
        if (command >= 0) {
            sudo.add(new Sudo(size, message.substring(command + 8)));
        }
        size++;
    }

    private static int i(Matcher m, int group) {
        return Integer.parseInt(m.group(group));
    }

    /** A number for the letters and digits of a message; other characters are written differently by different logs. 0 when there are too few. */
    public static long key(String program, String message) {
        int from = message.startsWith("message repeated ") ? Math.max(0, message.indexOf('[')) : 0;
        long h = program.hashCode();
        int letters = 0;
        for (int i = from; i < message.length() && letters < 200; i++) {
            char c = message.charAt(i);
            if (c == '#' || c == '\\') {
                return 0;                                      // the start of a code for a special character
            }
            if (c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z') {
                h = h * 1_000_003 + c;
                letters++;
            } else if (c >= 127 || c < 32 && c != '\t') {
                return 0;
            }
        }
        return letters < 8 ? 0 : h == 0 ? 1 : h;
    }

    private int template(String program, String message) {
        StringBuilder b = new StringBuilder(program).append(": ");
        boolean digit = false;
        for (int i = 0; i < message.length() && b.length() < program.length() + 82; i++) {
            char c = message.charAt(i);
            boolean d = c >= '0' && c <= '9';
            if (!d || !digit) {
                b.append(d ? '#' : c);
            }
            digit = d;
        }
        String key = b.toString();
        Integer id = known.get(key);
        if (id == null) {
            if (templates.size() >= MAX_TEMPLATES) {
                return -1;
            }
            id = templates.size();
            templates.add(key);
            known.put(key, id);
        }
        return id;
    }

    /** The old format has no year: walk back from the time the file was last written. */
    private void years(ZoneId zone, double reference) {
        LocalDateTime ref = LocalDateTime.ofInstant(Instant.ofEpochSecond((long) reference), zone);
        int year = ref.getYear();
        int later = -1;
        for (int i = size - 1; i >= 0; i--) {
            if (!Double.isNaN(time[i])) {
                continue;
            }
            long p = unresolved[i];
            int month = (int) (p / 100_000_000);
            if (later < 0 ? month > ref.getMonthValue() + 1 : month - later >= 6) {
                year--;
            }
            later = month;
            try {
                time[i] = LocalDateTime.of(year, month, (int) (p / 1_000_000 % 100), (int) (p / 10_000 % 100), (int) (p / 100 % 100), (int) (p % 100))
                        .atZone(zone).toEpochSecond();
            } catch (DateTimeException e) {
                time[i] = Double.NaN;
            }
        }
        int n = 0;                                             // leave out lines whose date does not exist
        int[] moved = new int[size];
        for (int i = 0; i < size; i++) {
            moved[i] = n;
            if (!Double.isNaN(time[i])) {
                time[n] = time[i];
                line[n] = line[i];
                key[n] = key[i];
                template[n++] = template[i];
            }
        }
        if (n < size) {
            boots.replaceAll(b -> Math.max(0, moved[b]));
            sudo.replaceAll(x -> new Sudo(Math.max(0, moved[x.entry]), x.command));
            size = n;
        }
        unresolved = null;
    }
}
