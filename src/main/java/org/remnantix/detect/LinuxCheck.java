package org.remnantix.detect;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.DateTimeException;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.remnantix.core.BlindSpot;
import org.remnantix.core.Bytes;
import org.remnantix.core.Finding;
import org.remnantix.core.Rule;
import org.remnantix.core.Text;
import org.remnantix.parse.Commands;
import org.remnantix.parse.TextLog;
import org.sleuthkit.datamodel.AbstractFile;
import org.sleuthkit.datamodel.Content;
import org.sleuthkit.datamodel.FileSystem;
import org.sleuthkit.datamodel.TskCoreException;
import org.sleuthkit.datamodel.TskData;

/** Checks Linux logs, login records, shell histories and file dates. */
public final class LinuxCheck {

    private static final Set<String> TEXT_LOGS = Set.of("auth.log", "secure", "syslog", "messages", "kern.log", "daemon.log", "user.log", "cron", "cron.log");
    static final Set<String> HISTORIES = Set.of(".bash_history", ".zsh_history", ".sh_history", ".ash_history", ".history", "fish_history");
    private static final Pattern ROTATED = Pattern.compile("(.*?)[.-](?:\\d+|\\d{8})");
    private static final Pattern AUDIT = Pattern.compile("type=(\\S+) msg=audit\\((\\d+)\\.(\\d+):(\\d+)\\):");
    private static final int LOGIN = 384;
    private static final double DAY = 86_400;
    private static final String OLDER = "The creation date is set by Linux when the file is created on this disk, so it cannot be older than the file "
            + "system itself.";

    /** A regular message that is missing for a while. */
    private record Gap(Item file, String path, double from, double to, long period, long lost, String message, boolean login, boolean sameClock) {
    }

    private final Job job;
    private final List<Gap> gaps = new ArrayList<>();
    /** When the system started or went to sleep, from all logs. */
    private final List<Double> pauses = new ArrayList<>();
    private final Map<Long, ZoneId> zones = new HashMap<>();
    private Item file;
    private String path;
    private boolean own;                                       // the file lies on the Linux system that wrote it

    private LinuxCheck(Job job) {
        this.job = job;
    }

    public static void run(Job job) throws TskCoreException {
        LinuxCheck c = new LinuxCheck(job);
        c.dates();
        c.clock();
        c.logs();
        c.histories();
    }

    private static String base(String name) {
        Matcher m = ROTATED.matcher(name);
        return m.matches() ? m.group(1) : name;
    }

    private void open(Item f) throws TskCoreException {
        file = f;
        path = f.path();
        own = f.onLinux(job);
    }

    private boolean corrected(double late, double early) {
        return job.journal != null && job.journal.corrected(late, early);
    }

    private Finding add(Rule rule, double confidence, String text) {
        return job.add(new Finding(rule, file.id, path, confidence, text));
    }

    // ---------------------------------------------------------------- file dates

    private void dates() throws TskCoreException {
        for (Item.Own o : job.own) {
            for (Item f : o.odd) {
                open(f);
                if (f.changed < f.created - 2) {
                    if (!corrected(f.created, f.changed)) {
                        early(f.created, f.changed, "a hex editor");
                    }
                } else {
                    add(Rule.TS_BEFORE_FS_CREATION, 0.92, OLDER).with("Created", Text.date(f.created)).with("File system created", Text.date(madeBy(o)));
                }
            }
        }
        Content source = job.db.getContentById(job.source);
        if (!(source instanceof org.sleuthkit.datamodel.Image image)) {
            return;
        }
        for (FileSystem fs : job.db.getImageFileSystems(image)) {
            if (fs.getFsType() != TskData.TSK_FS_TYPE_ENUM.TSK_FS_TYPE_EXT4) {
                continue;
            }
            // lost+found is created together with the file system
            List<AbstractFile> first = job.files("fs_obj_id = " + fs.getId() + " AND meta_addr = 11 AND name = 'lost+found' AND " + Job.EXISTING);
            long made = first.isEmpty() ? fs.getRootDirectory().getCrtime() : first.get(0).getCrtime();
            if (made <= 0) {
                continue;
            }
            String where = "fs_obj_id = " + fs.getId() + " AND type = 0 AND meta_type = 1 AND " + Job.EXISTING + " AND name <> '.' AND name <> '..' AND crtime > 0";
            job.checked.add("Linux (ext4) file system: dates of " + job.db.countFilesWhere("data_source_obj_id = " + job.source + " AND " + where) + " files");
            int listed = 0;
            // System images are filled within the first hour with files that keep their original change time.
            for (AbstractFile f : job.files(where + " AND ctime > 0 AND ctime < crtime - 2 AND crtime > " + (made + 3600) + " LIMIT " + Job.LIMIT)) {
                if (corrected(f.getCrtime(), f.getCtime())) {
                    continue;
                }
                open(new Item(f));
                early(f.getCrtime(), f.getCtime(), "debugfs");
                listed++;
            }
            for (AbstractFile f : job.files(where + " AND crtime < " + (made - 60) + " LIMIT " + (Job.LIMIT - Math.min(listed, Job.LIMIT - 1)))) {
                open(new Item(f));
                add(Rule.TS_BEFORE_FS_CREATION, 0.92, OLDER).with("Created", Text.date(f.getCrtime())).with("File system created", Text.date(made));
            }
        }
    }

    private void early(double created, double changed, String tool) {
        double by = created - changed;
        add(Rule.TS_CTIME_BEFORE_BIRTH, by > DAY ? 0.95 : by > 600 ? 0.85 : 0.6, "Linux sets the change time itself, for the first time when the file is created. Here it is "
                + Text.duration(by) + " older than the creation, which needs direct editing of the disk (for example with " + tool + ") or a changed clock.")
                .at(created).with("Created", Text.date(created)).with("Changed", Text.date(changed));
    }

    private static double madeBy(Item.Own o) {
        try {
            return o.disk.made();
        } catch (IOException e) {
            return 0;
        }
    }

    /** Clock changes that only the file system noticed, for example because the logs about them were removed. */
    private void clock() {
        List<Job.Clock> steps = job.clock.stream().filter(c -> !corrected(c.before(), c.after()))
                .sorted(Comparator.comparingDouble(c -> c.after() - c.before())).toList();
        java.util.Set<String> seen = new java.util.HashSet<>();
        for (Job.Clock c : steps) {
            if (!seen.add(c.id() + c.system())) {
                continue;
            }
            long alike = steps.stream().filter(x -> x.id() == c.id() && x.system().equals(c.system())).count();
            double by = c.before() - c.after();
            // Windows keeps the clock of a PC in local time, Linux in UTC. A PC with both is off by the time zone after each start.
            boolean zone = by < 14.1 * 3600 && Math.abs(by / 900 - Math.round(by / 900)) * 900 < 90;
            job.add(new Finding(Rule.FS_CLOCK_SET_BACK, c.id(), c.path(), zone ? 0.35 : 0.6, c.system() + " the time goes back by " + Text.duration(by) + ". Linux writes these times "
                    + "itself, so the clock was set back" + (c.path().equals("-") ? "." : ", or the disk was edited directly.") + (zone ? " The step is a full time zone, which also "
                    + "happens on PCs with both Windows and Linux." : ""))).at(c.after()).with("Clock before", Text.date(c.before())).with("Clock after", Text.date(c.after()))
                    .with("Such places", alike > 1 ? alike : null);
        }
    }

    // ---------------------------------------------------------------- logs

    private void logs() throws TskCoreException {
        int read = 0;
        for (Item f : job.items("(parent_path LIKE '%/var/log/' OR parent_path LIKE '%/var/log/audit/') AND meta_type = 1 AND size > 0",
                i -> (i.folder.endsWith("/var/log/") || i.folder.endsWith("/var/log/audit/")) && i.size > 0 && i.node.isFile())) {
            if (job.cancelled.getAsBoolean()) {
                return;
            }
            open(f);
            String base = base(f.name);
            boolean rotated = !base.equals(f.name);
            try {
                if (base.equals("wtmp") || base.equals("btmp")) {
                    logins(rotated);
                } else if (base.equals("audit.log")) {
                    audit();
                } else if (TEXT_LOGS.contains(base)) {
                    text(rotated);
                } else {
                    continue;
                }
                read++;
            } catch (IOException e) {
                job.missed("A Linux log could not be read: " + e.getMessage());
            }
        }
        gaps();
        if (read > 0) {
            job.checked.add(read + " Linux logs and login files");
        }
    }

    /** The time zone in /etc/timezone, or null when the system does not name it. */
    private ZoneId zone() {
        return zones.computeIfAbsent(file.disk, id -> {
            try {
                for (Item f : job.items((id == 0 ? "" : "fs_obj_id = " + id + " AND ") + "parent_path = '/etc/' AND name = 'timezone'",
                        i -> i.disk == id && i.folder.endsWith("/etc/") && i.name.equals("timezone"))) {
                    return ZoneId.of(new String(f.bytes().readAll(100), StandardCharsets.US_ASCII).trim());
                }
            } catch (TskCoreException | IOException | DateTimeException e) {
                return null;
            }
            return null;
        });
    }

    /** The longest silence that the rhythm of the log itself explains. */
    private static double silence(double[] times, int n, double floor) {
        if (n < 10) {
            return Math.max(floor, 3600);
        }
        double[] t = Arrays.copyOf(times, n);
        Arrays.sort(t);
        double[] gap = new double[n - 1];
        for (int i = 1; i < n; i++) {
            gap[i - 1] = t[i] - t[i - 1];
        }
        Arrays.sort(gap);
        return Math.max(floor, 5 * gap[(int) Math.min(gap.length - 1, Math.ceil(0.99 * (gap.length - 1)))]);
    }

    private void text(boolean rotated) throws IOException {
        ZoneId zone = zone();
        TextLog log = TextLog.read(file.bytes(), zone == null ? ZoneOffset.UTC : zone, file.modified > 0 ? file.modified : job.now, job.cancelled);
        if (log == null) {
            return;
        }
        if (log.zeroRuns > 0) {
            add(Rule.LOG_NUL_REGION, 0.8, "Programs never write zero bytes into a text log. Such a region appears when a part of the log is overwritten, or "
                    + "when the file is cut while a program still writes to it.")
                    .with("Zero bytes", log.zeroBytes).with("Regions", log.zeroRuns).with("First at byte", log.firstZero);
        }
        if (log.size == 0) {
            return;
        }
        String base = base(file.name);
        if (base.equals("auth.log") || base.equals("secure")) {
            job.loginLogs.add(new JournalCheck.Lines(file, path, base.equals("secure"), Arrays.copyOf(log.time, log.size), Arrays.copyOf(log.key, log.size)));
        }
        boolean sameClock = !log.bsd || zone != null;
        double last = log.time[0];
        double back = 120;
        int at = -1;
        for (int i = 1; i < log.size; i++) {
            if (log.time[i - 1] - log.time[i] > back && !(sameClock && corrected(log.time[i - 1], log.time[i]))) {
                back = log.time[i - 1] - log.time[i];
                at = i;
            }
            last = Math.max(last, log.time[i]);
        }
        if (at > 0) {
            add(Rule.LOG_TIME_REVERSAL, back > 3600 ? 0.65 : 0.45, "Lines are added in the order of time. At line " + log.line[at] + " the time jumps back by "
                    + Text.duration(back) + ": lines were inserted or moved, or the clock was changed.")
                    .at(log.time[at]).with("Line", log.line[at]).with("Before", Text.date(log.time[at - 1])).with("After", Text.date(log.time[at]));
        }
        log.boots.forEach(b -> pauses.add(log.time[b]));
        missing(log, base.equals("auth.log") || base.equals("secure"), sameClock);
        for (TextLog.Sudo s : log.sudo) {
            for (String meaning : Commands.onLinux(s.command())) {
                add(Rule.HIST_AF_COMMAND, 0.65, "The log shows a command, run with administrator rights, that " + meaning + ".")
                        .title("Command that " + meaning + " (sudo)").at(log.time[s.entry()]).with("Line", log.line[s.entry()])
                        .with("Command", Text.cut(s.command(), 500));
            }
        }
        if (own) {
            written(log.time[0], last, silence(log.time, log.size, 120) + (log.bsd && zone == null ? 14 * 3600 : 0),
                    log.bsd && zone == null ? 14 * 3600 : 0, rotated, "entry", Rule.LOG_MTIME_BEFORE_LAST_ENTRY, Rule.LOG_WRITTEN_AFTER_LAST_ENTRY,
                    Rule.LOG_NEWER_THAN_CONTENT);
        }
    }

    /** Compares the dates of a log file with the dates inside it. */
    private void written(double first, double last, double tail, double margin, boolean rotated, String what, Rule older, Rule after, Rule newer) {
        double modified = file.modified;
        double created = file.created;
        if (modified > 0 && modified < last - 120 - margin && !corrected(last, modified)) {
            add(older, 0.85, "Adding an " + what + " updates the file's modified date, so the file cannot be older than its newest " + what
                    + ": its date was set back, or the clock was.").at(last).with("Modified", Text.date(modified)).with("Newest " + what, Text.date(last));
        } else if (after != null && modified - last > tail) {
            add(after, 0.6, "The file was changed " + Text.duration(modified - last) + " after its newest " + what + ", longer than the rhythm of this log "
                    + "explains: the newest entries were removed, or the file was written again.")
                    .at(modified).with("Modified", Text.date(modified)).with("Newest " + what, Text.date(last))
                    .blind(new BlindSpot(last, modified, file.name, true));
        }
        if (created > 0 && created > first + 300 + margin) {
            add(newer, rotated ? 0.35 : 0.75, "The file was created after the first " + what + " it contains, so the content was copied into a new file. "
                    + "Editors and 'sed -i' do this." + (rotated ? " Log rotation can also do it." : ""))
                    .at(created).with("Created", Text.date(created)).with("First " + what, Text.date(first));
        }
    }

    /** Messages that come at a fixed interval, of which some are missing. */
    private void missing(TextLog log, boolean login, boolean sameClock) {
        Map<Integer, List<Integer>> series = new HashMap<>();
        for (int i = 0; i < log.size; i++) {
            if (log.template[i] >= 0) {
                series.computeIfAbsent(log.template[i], k -> new ArrayList<>()).add(i);
            }
        }
        for (Map.Entry<Integer, List<Integer>> s : series.entrySet()) {
            int n = s.getValue().size();
            if (n < 8) {
                continue;
            }
            double[] t = s.getValue().stream().mapToDouble(i -> log.time[i]).sorted().toArray();
            double[] d = new double[n - 1];
            for (int i = 1; i < n; i++) {
                d[i - 1] = t[i] - t[i - 1];
            }
            double period = median(d);
            if (period < 1) {
                continue;
            }
            if (median(Arrays.stream(d).map(x -> Math.abs(x - period)).toArray()) > 0.15 * period) {
                continue;
            }
            long big = Arrays.stream(d).filter(x -> x > 1.9 * period).count();
            if (big > 3 && n / ((t[n - 1] - t[0]) / period + 1) < 0.6) {
                continue;                                      // comes in bursts, with long silences between them
            }
            for (int i = 0; i < d.length && gaps.size() < 10_000; i++) {
                long lost = Math.round(d[i] / period) - 1;
                if (d[i] > 1.9 * period && lost > 0) {
                    gaps.add(new Gap(file, path, t[i], t[i + 1], Math.round(period), lost, log.templates.get(s.getKey()), login, sameClock));
                }
            }
        }
    }

    /** Reports the gaps that no restart explains; auth.log does not name restarts itself, so this waits for the other logs. */
    private void gaps() {
        gaps.sort(Comparator.comparing(Gap::path).thenComparingDouble(Gap::from));
        Gap last = null;
        Finding finding = null;
        int more = 0;
        int listed = 0;
        for (Gap g : gaps) {
            if (pauses.stream().anyMatch(p -> p > g.from - 1 && p < g.to + 1) || g.sameClock && job.journal != null
                    && (job.journal.restarted(g.from, g.to) || g.login && job.journal.covers(g.from, g.to))) {
                continue;
            }
            if (last != null && last.path.equals(g.path) && g.from < last.to) {
                finding.with("Other messages missing there", ++more);
                continue;
            }
            if (++listed > Job.LEADS) {
                return;
            }
            last = g;
            more = 0;
            file = g.file;
            path = g.path;
            finding = add(Rule.LOG_PERIODIC_GAP, Math.min(0.5 + 0.1 * g.lost, 0.8), "This message comes every " + g.period + " seconds. Between "
                    + Text.date(g.from) + " and " + Text.date(g.to) + " it is missing " + g.lost + " time(s) without a restart, so lines were removed.")
                    .at(g.from).with("Message", g.message).with("Missing", g.lost).blind(new BlindSpot(g.from, g.to, file.name, true));
        }
    }

    private static double median(double[] values) {
        double[] v = values.clone();
        Arrays.sort(v);
        int m = v.length / 2;
        return v.length % 2 == 1 ? v[m] : (v[m - 1] + v[m]) / 2;
    }

    // ---------------------------------------------------------------- login records and audit log

    private void logins(boolean rotated) throws IOException {
        byte[] b = file.bytes().readAll(64 << 20);
        int n = b.length / LOGIN;
        double[] time = new double[n];
        int live = 0;
        int zeros = 0;
        int firstZero = -1;
        double back = 60;
        double from = 0;
        double to = 0;
        double before = 0;
        int previous = 0;
        for (int i = 0; i < n; i++) {
            int at = i * LOGIN;
            if (Bytes.isZero(b, at, at + LOGIN)) {
                zeros++;
                firstZero = firstZero < 0 ? i : firstZero;
                continue;
            }
            int type = Bytes.i32(b, at) & 0xFFFF;
            double t = Bytes.u32(b, at + 340);
            if (type > 9 || t <= 0) {
                continue;
            }
            boolean clock = type == 3 || type == 4 || previous == 3 || previous == 4;            // a recorded clock change
            if (live > 0 && !clock && before - t > back && !corrected(before, t)) {
                back = before - t;
                from = before;
                to = t;
            }
            before = t;
            previous = type;
            time[live++] = t;
        }
        if (zeros > 0) {
            add(Rule.LOGIN_ZEROED_RECORDS, 0.85, "Linux only adds records to this file and never empties one. " + zeros + " record(s) were erased, as login "
                    + "wiping tools do.").with("First erased record", firstZero).with("Erased records", zeros);
        }
        if (file.size % LOGIN != 0) {
            add(Rule.LOGIN_PARTIAL_RECORD, 0.6, "Every record has 384 bytes, but the file does not end at the end of a record: it was cut or edited.")
                    .with("Extra bytes", file.size % LOGIN);
        }
        if (live == 0) {
            return;
        }
        if (to > 0) {
            add(Rule.LOGIN_TIME_REVERSAL, 0.6, "Login records are added in the order of time. Here the time jumps back by " + Text.duration(back)
                    + " without a recorded clock change: records were inserted or moved.").at(to).with("Before", Text.date(from)).with("After", Text.date(to));
        }
        if (own && file.size <= b.length) {
            double last = Arrays.stream(time, 0, live).max().orElse(0);
            written(time[0], last, silence(time, live, 300), 0, rotated, "record", Rule.LOGIN_MTIME_BEFORE_LAST, null, Rule.LOGIN_FILE_REWRITTEN);
        }
    }

    private void audit() throws IOException {
        String text = new String(file.bytes().readAll(256 << 20), StandardCharsets.ISO_8859_1);
        Matcher m = AUDIT.matcher(text);
        List<long[]> serials = new ArrayList<>();
        while (m.find()) {
            if (m.group(2).length() > 12 || m.group(4).length() > 18) {
                continue;
            }
            long start = m.group(1).equals("DAEMON_START") || m.group(1).equals("SYSTEM_BOOT") ? 1 : 0;
            serials.add(new long[]{Long.parseLong(m.group(4)), Long.parseLong(m.group(2)), start});
        }
        int listed = 0;
        for (int i = 1; i < serials.size() && listed < Job.LEADS; i++) {
            long[] a = serials.get(i - 1);
            long[] b = serials.get(i);
            long lost = b[0] - a[0] - 1;
            // A few numbers can arrive out of order; look back before calling them missing.
            if (lost < 1 || lost > 10_000_000 || a[2] == 1 || b[2] == 1 || near(serials, i, a[0], b[0])) {
                continue;
            }
            listed++;
            add(Rule.AUDIT_SERIAL_GAP, lost < 5 ? 0.55 : 0.7, "Every audit event gets the next serial number. " + lost + " number(s) between " + a[0] + " ("
                    + Text.date(a[1]) + ") and " + b[0] + " (" + Text.date(b[1]) + ") are missing, so records were removed.")
                    .at(a[1]).with("Missing records", lost).blind(new BlindSpot(a[1], b[1], file.name, true));
        }
    }

    private static boolean near(List<long[]> serials, int at, long low, long high) {
        for (int k = Math.max(0, at - 200); k < Math.min(serials.size(), at + 200); k++) {
            if (serials.get(k)[0] > low && serials.get(k)[0] < high) {
                return true;
            }
        }
        return false;
    }

    // ---------------------------------------------------------------- shell histories

    private void histories() throws TskCoreException {
        int read = 0;
        for (Item f : job.items("name IN ('.bash_history', '.zsh_history', '.sh_history', '.ash_history', '.history', 'fish_history')", i -> HISTORIES.contains(i.name))) {
            open(f);
            read++;
            if (f.link) {
                if (f.size == "/dev/null".length()) {
                    add(Rule.HIST_DEVNULL, 0.7, "The history file is only a link, and its target has the same length as /dev/null. Commands written there "
                            + "are lost.");
                }
                continue;
            }
            if (f.size == 0) {
                add(Rule.HIST_EMPTY, 0.25, "The history file exists but is empty, as after the command 'history -c'.").at(f.modified);
                continue;
            }
            try {
                String text = new String(f.bytes().readAll(16 << 20), StandardCharsets.UTF_8);
                int number = 0;
                double time = 0;
                int found = 0;
                for (String line : text.split("\n")) {
                    number++;
                    if (line.length() > 8 && line.length() < 14 && line.charAt(0) == '#' && line.substring(1).chars().allMatch(Character::isDigit)) {
                        time = Double.parseDouble(line.substring(1));
                        continue;
                    }
                    for (String meaning : Commands.onLinux(line)) {
                        if (found++ < Job.LIMIT) {
                            add(Rule.HIST_AF_COMMAND, 0.6, "The user ran a command that " + meaning + ".").title("Command that " + meaning + " (shell history)")
                                    .at(time).with("Line", number).with("Command", Text.cut(line.strip(), 500));
                        }
                    }
                    time = 0;
                }
            } catch (IOException e) {
                job.missed("A shell history could not be read: " + e.getMessage());
            }
        }
        if (read > 0) {
            job.checked.add(read + " Linux shell histories");
        }
    }
}
