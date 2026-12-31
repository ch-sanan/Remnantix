package org.remnantix.detect;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.remnantix.core.BlindSpot;
import org.remnantix.core.ByteSource;
import org.remnantix.core.Bytes;
import org.remnantix.core.Finding;
import org.remnantix.core.Rule;
import org.remnantix.core.Text;
import org.remnantix.parse.Commands;
import org.remnantix.parse.Journal;
import org.remnantix.parse.Journal.Field;
import org.remnantix.parse.OwnDisk;
import org.remnantix.parse.TextLog;
import org.sleuthkit.datamodel.AbstractFile;
import org.sleuthkit.datamodel.FileSystem;
import org.sleuthkit.datamodel.TskCoreException;

/** Checks the systemd journal: every entry has a running number, a checksum, the time, and the time since the computer was started. */
final class JournalCheck {

    /** The lines of a login log (auth.log or secure). */
    record Lines(Item file, String path, boolean privateOnly, double[] time, long[] key) {
    }

    /** Entries of one file that follow each other without a gap and without a step back of the clock. */
    private static final class Run {
        final Source source;
        final String boot;
        final long first;
        final double from;
        final double sinceBoot;
        final String text;
        long last;
        double to;
        double shift;                                          // real time minus time since the start, at the last entry

        Run(Source source, Journal.Entry e) {
            this.source = source;
            boot = e.boot();
            first = last = e.number();
            from = to = e.time();
            sinceBoot = e.sinceBoot();
            text = Text.cut(String.valueOf(e.get(Field.MESSAGE)), 300);
            shift = from - sinceBoot;
        }
    }

    /** A journal file, and what is needed of it later. */
    private static final class Source {
        Item file;
        String path;
        boolean system;
        boolean archived;
        boolean unfinished;                                    // in use when the computer lost its power
        long number;
        double first;
        double last;
        double sinceBoot;
        String boot;
    }

    /** A login message in the journal. */
    private record Message(double time, long key, String text, boolean secret, String boot, double sinceBoot) {
    }

    private record Boot(double from, double to) {
    }

    /** Linux put its wrong clock right: what was written in this session before has a date that is too late. */
    private record Correction(double before, double after, double sinceBoot) {
    }

    /** A message of a service that sets the clock over the network. */
    private record Sync(String boot, double sinceBoot) {
    }

    private static final Set<String> TIME_SERVICES = Set.of("systemd-timesyncd", "chronyd", "ntpd", "ntpdate", "sntp");
    private static final Pattern CLOCK_SET = Pattern.compile("synchroni[sz]|stepped|clock wrong|time reset|step time", Pattern.CASE_INSENSITIVE);
    private static final Pattern LOGGER = Pattern.compile("(?:rsyslog|syslog-ng|syslog|auditd)\\.service|System Logging Service|Security Audit(?:ing| Logging) Service");
    private static final int MAX_MESSAGES = 400_000;
    /** A step back of the clock that counts, in seconds. */
    private static final double STEP = 120;
    /** Linux applies the time zone to the clock in the first seconds. */
    private static final double STARTING = 30;
    private static final double HOUR = 3600;
    private static final double DAY = 86_400;

    private final Job job;
    private final List<Message> messages = new ArrayList<>();
    private final Map<String, Boot> boots = new HashMap<>();
    private final List<Sync> syncs = new ArrayList<>();
    private final List<Correction> corrections = new ArrayList<>();
    private final List<double[]> suppressed = new ArrayList<>();
    private boolean all = true;                                // no file and no message was left out
    private double begin = Double.MAX_VALUE;                   // the time the system journal covers
    private double end;

    private JournalCheck(Job job) {
        this.job = job;
    }

    static void run(Job job) throws TskCoreException {
        JournalCheck c = new JournalCheck(job);
        job.journal = c;
        Map<String, List<Item>> folders = new LinkedHashMap<>();
        for (Item f : job.items("parent_path LIKE '%/log/journal/_%/' AND meta_type = 1 AND size > 0 AND (name LIKE '%.journal' OR name LIKE '%.journal~')",
                i -> i.folder.contains("/log/journal/") && i.size > 0 && i.node.isFile() && (i.name.endsWith(".journal") || i.name.endsWith(".journal~")))) {
            folders.computeIfAbsent(f.disk + f.folder, k -> new ArrayList<>()).add(f);
        }
        int files = 0;
        long entries = 0;
        for (List<Item> folder : folders.values()) {
            entries += c.folder(folder);
            files += folder.size();
        }
        c.empty(folders.keySet());
        if (files > 0) {
            job.checked.add(files + " files of the systemd journal with " + entries + " entries" + (c.begin < c.end
                    ? " from " + Text.date(c.begin) + " to " + Text.date(c.end) : ""));
        }
    }

    /** True when the computer was started between these times. */
    boolean restarted(double from, double to) {
        return boots.values().stream().anyMatch(b -> b.from > from - 5 && b.from < to + 5);
    }

    /** True when the journal holds the login messages of this time, so that comparing the two shows whether lines were removed. */
    boolean covers(double from, double to) {
        return all && messages.size() >= 20 && begin <= from && end >= to;
    }

    private Finding add(Source s, Rule rule, double confidence, String text) {
        return job.add(new Finding(rule, s.file.id, s.path, confidence, text));
    }

    // ---------------------------------------------------------------- reading

    private long folder(List<Item> files) throws TskCoreException {
        List<Run> runs = new ArrayList<>();
        List<Source> sources = new ArrayList<>();
        long entries = 0;
        for (Item f : files) {
            if (job.cancelled.getAsBoolean()) {
                all = false;
                return entries;
            }
            Source s = new Source();
            s.file = f;
            s.path = f.path();
            s.system = f.name.startsWith("system");
            s.archived = f.name.contains("@");
            try {
                Journal j = Journal.open(f.bytes());
                if (j == null) {
                    all = false;
                    job.missed(s.path + " is not a readable systemd journal: its beginning is damaged or was overwritten.");
                    continue;
                }
                s.unfinished = j.open || f.name.endsWith("~");
                new Reading(s, runs).read(j);
                entries += j.found;
                if (j.found > 0) {
                    sources.add(s);
                    content(s, j);
                }
            } catch (IOException e) {
                all = false;
                job.missed("A file of the systemd journal could not be read: " + e.getMessage());
            }
        }
        gaps(runs, sources);
        sources.forEach(this::dates);
        beginning(sources, runs);
        return entries;
    }

    /** Goes through the entries of one file. */
    private final class Reading {
        private final Source source;
        private final List<Run> runs;
        private Run run;
        private Journal.Entry stopped;

        Reading(Source source, List<Run> runs) {
            this.source = source;
            this.runs = runs;
        }

        void read(Journal j) throws IOException {
            j.read(this::entry, job.cancelled);
            stopped(null);
            if (j.broken && run != null && j.lastNumber > run.last) {
                run.last = j.lastNumber;                       // the rest is there, but cannot be read
            }
            all &= !j.broken && !j.shortened;
        }

        private void entry(Journal.Entry e) {
            if (e.time() <= 0 || e.time() > job.now + 10 * DAY * 365) {
                return;
            }
            boolean sameBoot = run != null && run.boot.equals(e.boot());
            if (source.first == 0) {
                source.number = e.number();
                source.first = e.time();
                source.sinceBoot = e.sinceBoot();
                source.boot = e.boot();
            }
            source.last = Math.max(source.last, e.time());
            Boot b = boots.get(e.boot());
            if (b == null || e.time() < b.from || e.time() > b.to) {
                boots.put(e.boot(), b == null ? new Boot(e.time(), e.time()) : new Boot(Math.min(b.from, e.time()), Math.max(b.to, e.time())));
            }
            double now = e.time() - e.sinceBoot();
            if (sameBoot && e.number() == run.last + 1 && run.shift - now <= STEP) {
                run.last = e.number();
                run.to = e.time();
                run.shift = now;
            } else {
                run = new Run(source, e);
                runs.add(run);
            }
            message(e);
        }

        private void message(Journal.Entry e) {
            String text = e.get(Field.MESSAGE);
            String program = e.get(Field.SYSLOG_IDENTIFIER);
            if (text == null || program == null) {
                return;
            }
            if (program.equals("systemd")) {
                if (text.startsWith("Stopped ") && LOGGER.matcher(text).find()) {
                    stopped = e;
                } else if (stopped != null && text.startsWith("Started ") && LOGGER.matcher(text).find()) {
                    stopped = null;
                }
            }
            if (stopped != null && (!stopped.boot().equals(e.boot()) || e.sinceBoot() - stopped.sinceBoot() > 600)) {
                stopped(e);
            }
            if (TIME_SERVICES.contains(program) && CLOCK_SET.matcher(text).find()) {
                syncs.add(new Sync(e.boot(), e.sinceBoot()));
            }
            if (program.equals("systemd-journald") && text.startsWith("Suppressed ")) {
                suppressed.add(new double[]{e.time() - 120, e.time() + 5});
            }
            if (program.equals("sudo")) {
                int c = text.indexOf("COMMAND=");
                if (c >= 0) {
                    sudo(e, text.substring(c + 8));
                }
            }
            String facility = e.get(Field.SYSLOG_FACILITY);
            if ("4".equals(facility) || "10".equals(facility)) {
                if (messages.size() >= MAX_MESSAGES) {
                    all = false;
                } else {
                    messages.add(new Message(e.time(), TextLog.key(program, text), program + ": " + Text.cut(text, 160), facility.equals("10"), e.boot(), e.sinceBoot()));
                }
            }
        }

        /** A logging service that was stopped while the computer went on running. */
        private void stopped(Journal.Entry e) {
            if (e != null && stopped != null && stopped.boot().equals(e.boot())) {
                add(source, Rule.LOGGER_STOPPED, 0.5, "The service was stopped and did not come back within ten minutes, while the computer went on running. "
                        + "Nothing was written to its logs in this time.").at(stopped.time()).with("Entry", stopped.get(Field.MESSAGE))
                        .with("Stopped", Text.date(stopped.time()));
            }
            stopped = null;
        }

        private void sudo(Journal.Entry e, String command) {
            for (String meaning : Commands.onLinux(command)) {
                add(source, Rule.HIST_AF_COMMAND, 0.65, "The journal shows a command, run with administrator rights, that " + meaning + ".")
                        .title("Command that " + meaning + " (sudo)").at(e.time()).with("Command", Text.cut(command, 500));
            }
        }
    }

    // ---------------------------------------------------------------- one file

    private void content(Source s, Journal j) {
        if (s.system) {
            begin = Math.min(begin, s.first);
            end = Math.max(end, s.last);
        }
        if (j.altered > 0) {
            add(s, Rule.JOURNAL_ALTERED, s.unfinished ? 0.45 : 0.9, "The journal keeps a checksum of every text. For " + j.altered + (j.altered == 1 ? " text" : " texts")
                    + " it does not fit, so the text was changed after it was written." + (s.unfinished
                    ? " The file was not closed properly; a power failure can also damage a part of it." : ""))
                    .with("Altered texts", j.altered).with("First of them", j.firstAltered);
        }
        long hidden = j.found - j.listed;
        if (!j.broken && hidden > (s.unfinished ? 20 : 0)) {
            add(s, Rule.JOURNAL_HIDDEN, 0.85, "The file holds " + j.found + " entries, but its list names only " + j.listed + ". Programs that read the journal follow "
                    + "the list and do not show the others.").with("Entries in the file", j.found).with("Entries in the list", j.listed);
        } else if (!j.broken && !s.unfinished && j.stated > j.found) {
            add(s, Rule.JOURNAL_GAP, 0.8, "The file says that it holds " + j.stated + " entries, but there are only " + j.found + ".")
                    .with("Missing entries", j.stated - j.found);
        }
        if (j.broken && !s.unfinished) {
            add(s, Rule.JOURNAL_ALTERED, 0.6, "The file was closed properly, but its structure is damaged after " + j.found + " entries. A part of it was overwritten.")
                    .with("Readable entries", j.found);
        }
    }

    /** Compares the dates of a journal file with the dates inside it. */
    private void dates(Source s) {
        try {
            if (!s.file.onLinux(job)) {
                return;                                        // a copy has the dates of the copying
            }
        } catch (TskCoreException e) {
            return;
        }
        double modified = s.file.modified;
        double created = s.file.created;
        if (modified > 0 && modified < s.last - 900 && !corrected(s.last, modified)) {
            add(s, Rule.JOURNAL_MTIME_BEFORE_LAST, 0.8, "Writing an entry updates the file's modified date, so the file cannot be older than its newest entry: "
                    + "its date was set back, or the clock was.").at(s.last).with("Modified", Text.date(modified)).with("Newest entry", Text.date(s.last));
        }
        // The first file of a start takes over what was written to memory before the disk was ready.
        if (created > 0 && created > s.first + 900 && s.sinceBoot > 900) {
            add(s, Rule.JOURNAL_REWRITTEN, 0.7, "The file was created " + Text.duration(created - s.first) + " after the first entry it contains, so the content was "
                    + "copied into a new file, for example to leave entries out.").at(created)
                    .with("Created", Text.date(created)).with("First entry", Text.date(s.first));
        }
    }

    // ---------------------------------------------------------------- all files of one computer

    /** Numbers that no file has. System and user journals share one series, which starts anew only with the computer. */
    private void gaps(List<Run> runs, List<Source> sources) {
        Map<String, List<Run>> byBoot = new LinkedHashMap<>();
        runs.forEach(r -> byBoot.computeIfAbsent(r.boot, k -> new ArrayList<>()).add(r));
        List<Run[]> gaps = new ArrayList<>();
        int steps = 0;
        for (List<Run> boot : byBoot.values()) {
            // Linux begins a new file when the clock goes back, so this has to look at all files together.
            boot.sort(Comparator.comparingDouble(r -> r.sinceBoot));
            for (int i = 1; i < boot.size() && steps < Job.LEADS; i++) {
                if (boot.get(i - 1).shift - (boot.get(i).from - boot.get(i).sinceBoot) > STEP) {
                    clock(boot.get(i - 1), boot.get(i));
                    steps++;
                }
            }
            boot.sort(Comparator.comparingLong(r -> r.first));
            Run reach = boot.get(0);
            for (Run r : boot) {
                // When space runs out, Linux removes the oldest files first; what is missing after an older file was not removed that way.
                if (r.first > reach.last + 1 && r.from >= reach.to - 5 && older(sources, reach.last + 1, r.from)) {
                    gaps.add(new Run[]{reach, r});
                }
                reach = r.last > reach.last ? r : reach;
            }
        }
        if (gaps.size() > 10) {
            long lost = gaps.stream().mapToLong(g -> g[1].first - g[0].last - 1).sum();
            Run a = gaps.stream().map(g -> g[0]).min(Comparator.comparingDouble(r -> r.to)).orElseThrow();
            Run b = gaps.stream().map(g -> g[1]).max(Comparator.comparingDouble(r -> r.from)).orElseThrow();
            add(a.source, Rule.JOURNAL_GAP, 0.55, "Every entry gets the next number. " + lost + " numbers are missing in " + gaps.size() + " places between "
                    + Text.date(a.to) + " and " + Text.date(b.from) + ". Such a pattern appears when a whole journal file, for example that of one user, was removed.")
                    .at(a.to).with("Missing entries", lost).with("Places", gaps.size());
            return;
        }
        for (Run[] g : gaps) {
            long lost = g[1].first - g[0].last - 1;
            add(g[1].source, Rule.JOURNAL_GAP, 0.75, "Every entry gets the next number. The numbers " + (g[0].last + 1) + " to " + (g[1].first - 1) + " are missing without a "
                    + "restart of the computer, so " + lost + (lost == 1 ? " entry was" : " entries were") + " removed.")
                    .at(g[0].to).with("Missing entries", lost).with("Last entry before", Text.date(g[0].to)).with("First entry after", Text.date(g[1].from))
                    .blind(new BlindSpot(g[0].to, g[1].from, "the systemd journal", true));
        }
    }

    private void clock(Run a, Run b) {
        double back = a.shift - (b.from - b.sinceBoot);
        boolean corrected = b.sinceBoot < STARTING || syncs.stream().anyMatch(s -> s.boot.equals(b.boot) && Math.abs(s.sinceBoot - b.sinceBoot) <= 5);
        if (corrected) {
            corrections.add(new Correction(b.from + back, b.from, b.sinceBoot));
        }
        add(b.source, Rule.JOURNAL_CLOCK_SET_BACK, corrected ? 0.3 : back > HOUR ? 0.6 : 0.45, "Between two entries the clock went back by " + Text.duration(back)
                + " although the time since the start went on. " + (corrected ? "Linux corrected a wrong clock itself, at the start or over the network, so this is normal."
                : "The clock was changed: files and logs written before it was put right carry a wrong date."))
                .at(b.from).with("Clock before", Text.date(b.from + back)).with("Clock after", Text.date(b.from))
                .with("Running since", Text.duration(b.sinceBoot)).with("Entry", b.text);
    }

    /** True when a date that is too late comes from the wrong clock that Linux corrected later. */
    boolean corrected(double late, double early) {
        return corrections.stream().anyMatch(c -> late <= c.before + 5 && late >= c.before - c.sinceBoot - 60 && early >= c.after - 5);
    }

    private static boolean older(List<Source> sources, long number, double before) {
        return sources.stream().anyMatch(s -> (s.system || s.archived) && s.number < number && s.first <= before);
    }

    /** A journal that begins in the middle of a session, although there was room for the older entries. */
    private void beginning(List<Source> sources, List<Run> runs) throws TskCoreException {
        // After a change of the clock the earliest time is not the earliest entry.
        Source first = sources.stream().filter(s -> s.system && runs.stream().noneMatch(r -> r.source != s && r.source.system
                && r.boot.equals(s.boot) && r.sinceBoot < s.sinceBoot))
                .min(Comparator.comparingDouble(s -> s.first)).orElse(null);
        if (first == null) {
            if (!sources.isEmpty()) {
                add(sources.get(0), Rule.JOURNAL_MISSING, 0.65, "The folder holds journals of users, but not the journal of the system, which is always written first.");
            }
            return;
        }
        boolean middle = first.sinceBoot >= 30;
        double folder = middle ? 0 : made(first.file);
        if (sources.size() > 90 || !middle && (folder <= 0 || first.first - folder < 900)) {
            return;
        }
        long used = 0;
        for (Source s : sources) {
            used += s.file.size;
        }
        long room = room(first.file);
        if (room > 0 && used < room / 4 && !limited(first.file)) {
            add(first, Rule.JOURNAL_OLD_REMOVED, 0.5, (middle ? "The journal begins " + Text.duration(first.sinceBoot) + " after the start of the computer"
                    : "Linux made the folder of this journal " + Text.duration(first.first - folder) + " before the first entry in it") + ", so older entries existed. Linux removes them only when the journal gets too large; here it used " + (used >> 20) + " MB of " + (room >> 20)
                    + " MB. 'journalctl --vacuum' or deleting the files does this.")
                    .at(first.first).with("First entry left", Text.date(first.first)).with("Its number", first.number)
                    .blind(new BlindSpot(first.first - BlindSpot.BEFORE_CLEARING, first.first, "the systemd journal", false));
        }
    }

    /** When the folder of the journal was made, which happens together with the first file in it; 0 when unknown. */
    private double made(Item f) throws TskCoreException {
        if (f.own != null) {
            OwnDisk.Node folder = f.own.folders.get(f.folder);
            return folder == null ? 0 : folder.created();
        }
        return f.file.getParent() instanceof AbstractFile folder && f.disk != 0 && job.db.getContentById(f.disk) instanceof FileSystem fs && fs.getFsType().name().equals("TSK_FS_TYPE_EXT4")
                ? folder.getCrtime() : 0;
    }

    /** How large the journal may become: a tenth of the disk, 4 GB at most; 0 when unknown or when the disk is nearly full. */
    private long room(Item f) {
        if (f.own != null) {
            return f.own.disk.free() > f.own.disk.size() / 5 ? Math.min(4L << 30, f.own.disk.size() / 10) : 0;
        }
        try {
            if (f.disk != 0 && job.db.getContentById(f.disk) instanceof FileSystem fs
                    && fs.getFsType().name().startsWith("TSK_FS_TYPE_EXT")) {
                byte[] b = new byte[1024];
                ByteSource disk = ByteSource.of(fs);
                if (disk.read(1024, b, 1024) == 1024 && Bytes.u16(b, 56) == 0xEF53 && Bytes.u32(b, 12) > Bytes.u32(b, 4) / 5) {
                    return Math.min(4L << 30, disk.size() / 10);
                }
            }
        } catch (TskCoreException | IOException e) {
            return 0;
        }
        return 0;
    }

    /** True when the settings of the computer limit the journal. */
    private boolean limited(Item journal) throws TskCoreException {
        for (Item f : job.items("fs_obj_id = " + journal.disk + " AND parent_path LIKE '%/systemd/%' AND "
                + "(name = 'journald.conf' OR parent_path LIKE '%/journald.conf.d/') AND meta_type = 1 AND size > 0",
                i -> i.disk == journal.disk && i.size > 0 && (i.name.equals("journald.conf") || i.folder.endsWith("/journald.conf.d/")))) {
            try {
                String text = new String(f.bytes().readAll(1 << 20), StandardCharsets.UTF_8);
                if (Pattern.compile("(?m)^\\s*(?:SystemMaxUse|SystemKeepFree|SystemMaxFiles|MaxRetentionSec)\\s*=\\s*\\S").matcher(text).find()) {
                    return true;
                }
            } catch (IOException e) {
                return true;
            }
        }
        return false;
    }

    /** The journal's folder of this computer without any journal in it. */
    private void empty(Set<String> withFiles) throws TskCoreException {
        for (Item f : job.items("parent_path = '/etc/' AND name = 'machine-id' AND meta_type = 1 AND size BETWEEN 32 AND 40",
                i -> i.folder.endsWith("/etc/") && i.name.equals("machine-id") && i.node.isFile() && i.size >= 32 && i.size <= 40)) {
            String id;
            try {
                id = new String(f.bytes().readAll(32), StandardCharsets.US_ASCII);
            } catch (IOException e) {
                continue;
            }
            if (!id.matches("[0-9a-f]{32}")) {
                continue;
            }
            long disk = f.disk;
            if (f.own != null) {
                f.own.folders.forEach((path, folder) -> {
                    if (path.endsWith("/log/journal/" + id + "/") && !withFiles.contains(disk + path)) {
                        gone(disk, path, folder.modified());
                    }
                });
                continue;
            }
            for (AbstractFile folder : job.files("fs_obj_id = " + disk + " AND parent_path = '/var/log/journal/' AND name = '" + id + "' AND meta_type = 2 AND " + Job.EXISTING)) {
                if (!withFiles.contains(disk + "/var/log/journal/" + id + "/")) {
                    gone(folder.getId(), Job.path(folder), folder.getMtime());
                }
            }
        }
    }

    private void gone(long object, String path, double changed) {
        job.add(new Finding(Rule.JOURNAL_MISSING, object, path, 0.65, "Linux made this folder for the journal of this computer and keeps at least one file in it. "
                + "It holds none: the journal was deleted.")).at(changed).with("Folder last changed", Text.date(changed));
    }

    // ---------------------------------------------------------------- the journal and the login log hold the same messages

    static void compare(Job job) {
        if (job.journal != null && !job.loginLogs.isEmpty() && job.journal.messages.size() >= 20) {
            job.journal.compare();
        }
    }

    private void compare() {
        if (job.loginLogs.stream().map(l -> l.file.disk).distinct().count() > 1) {
            return;                                            // several systems: it is not known which log belongs to which journal
        }
        messages.sort(Comparator.comparingDouble(Message::time));
        double shift = shift();
        if (Double.isNaN(shift)) {
            return;
        }
        Map<Long, double[]> lines = new HashMap<>();
        Map<Long, double[]> entries = new HashMap<>();
        Map<Long, List<Double>> collect = new HashMap<>();
        double from = Double.MAX_VALUE;
        for (Lines l : job.loginLogs) {
            for (int i = 0; i < l.time.length; i++) {
                collect.computeIfAbsent(l.key[i], k -> new ArrayList<>(1)).add(l.time[i] + shift);
                from = Math.min(from, l.time[i] + shift);
            }
        }
        collect.forEach((k, v) -> lines.put(k, v.stream().mapToDouble(x -> x).sorted().toArray()));
        collect.clear();
        messages.forEach(m -> collect.computeIfAbsent(m.key, k -> new ArrayList<>(1)).add(m.time));
        collect.forEach((k, v) -> entries.put(k, v.stream().mapToDouble(x -> x).toArray()));
        removedFromLog(lines, from);
        beganAgain(from);
        if (all) {
            removedFromJournal(entries, shift);
        }
    }

    /** What has to be added to the times of the log: old logs do not name their time zone. NaN when the two have too little in common. */
    private double shift() {
        Map<Long, Double> once = new HashMap<>();
        Set<Long> twice = new HashSet<>();
        for (Message m : messages) {
            if (m.key != 0 && once.put(m.key, m.time) != null) {
                twice.add(m.key);
            }
        }
        Map<Double, Integer> votes = new HashMap<>();
        for (Lines l : job.loginLogs) {
            for (int i = 0; i < l.time.length; i++) {
                Double t = twice.contains(l.key[i]) ? null : once.get(l.key[i]);
                if (t != null) {
                    double quarters = Math.rint((t - l.time[i]) / 900) * 900;
                    if (Math.abs(t - l.time[i] - quarters) < 5 && Math.abs(quarters) <= 15 * HOUR) {
                        votes.merge(quarters + 0.0, 1, Integer::sum);
                    }
                }
            }
        }
        return votes.entrySet().stream().filter(v -> v.getValue() >= 5).max(Map.Entry.comparingByValue()).map(Map.Entry::getKey).orElse(Double.NaN);
    }

    /** The clocks of old logs also change between summer and winter. */
    private static boolean has(double[] times, double t) {
        return times != null && (near(times, t) || near(times, t + HOUR) || near(times, t - HOUR));
    }

    private static boolean near(double[] times, double t) {
        int i = Arrays.binarySearch(times, t - 5);
        i = i < 0 ? -i - 1 : i;
        return i < times.length && times[i] <= t + 5;
    }

    /** The logging service starts after the first messages of a session and ends before the last ones. */
    private boolean edge(double t) {
        return boots.values().stream().anyMatch(b -> t >= b.from - 5 && t < b.from + 90 || t > b.to - 90 && t <= b.to + 5);
    }

    /** Login messages that are older than the log, although the program that writes the log was already there. */
    private void beganAgain(double from) {
        List<Message> older = messages.stream().filter(m -> m.key != 0 && m.time < from - 60 && !edge(m.time)).toList();
        if (older.size() < 20) {
            return;
        }
        Lines log = job.loginLogs.stream().filter(l -> l.time.length > 0).min(Comparator.comparingDouble(l -> l.time[0])).orElseThrow();
        double writer = 0;
        try {
            String name = log.privateOnly ? "secure" : "auth.log";
            for (Item f : job.items("(name = 'rsyslogd' OR parent_path LIKE '%/var/log/' AND name LIKE '" + name + "%') AND meta_type = 1",
                    i -> i.name.equals("rsyslogd") || i.folder.endsWith("/var/log/") && i.name.startsWith(name))) {
                if (f.disk != log.file.disk) {
                    continue;
                }
                if (!f.name.equals("rsyslogd") && job.loginLogs.stream().noneMatch(l -> l.path.equals(f.path()))) {
                    return;                                    // an older part of the log exists, but cannot be read
                }
                writer = f.name.equals("rsyslogd") ? f.created : writer;
            }
        } catch (TskCoreException e) {
            return;
        }
        double since = writer;
        long there = older.stream().filter(m -> m.time > since + 60).count();
        if (since > 0 && there >= 20) {
            double first = older.stream().mapToDouble(Message::time).filter(t -> t > since + 60).min().orElse(0);
            add(log, Rule.LOG_DELETED, 0.65, "The program that writes this log (rsyslog) was installed before " + Text.date(first) + ", and the journal has " + there + " login messages from "
                    + "before the first line of the log. No older part of the log exists. So the log was deleted, and a new one began.")
                    .at(from).with("First line now", Text.date(from)).with("Older messages in the journal", there)
                    .blind(new BlindSpot(first, from, log.file.name, true));
        }
    }

    private void removedFromLog(Map<Long, double[]> lines, double from) {
        boolean secure = job.loginLogs.stream().allMatch(l -> l.privateOnly);
        int present = 0;
        List<List<Message>> missing = new ArrayList<>();
        List<Message> group = null;
        long before = 0;
        for (Message m : messages) {
            if (m.key == 0 || m.time < from || secure && !m.secret || edge(m.time)) {
                continue;
            }
            // Repeated messages are written only once.
            boolean there = has(lines.get(m.key), m.time) || m.key == before && group == null;
            before = m.key;
            if (there) {
                present++;
                group = null;
            } else {
                if (group == null) {
                    group = new ArrayList<>();
                    missing.add(group);
                }
                group.add(m);
            }
        }
        int lost = missing.stream().mapToInt(List::size).sum();
        if (present < 20 || lost == 0 || missing.size() > Math.max(3, present / 10)) {
            return;                                            // this log is made in another way
        }
        for (List<Message> g : missing.subList(0, Math.min(missing.size(), Job.LEADS))) {
            Message a = g.get(0);
            Message b = g.get(g.size() - 1);
            Lines log = job.loginLogs.stream().filter(l -> l.time.length > 0).max(Comparator.comparingDouble(l -> l.time[l.time.length - 1])).orElseThrow();
            add(log, Rule.LOG_LINES_REMOVED, g.size() == 1 && lost < 3 ? 0.65 : 0.8, "Linux writes login messages to this log and to the journal. The journal has "
                    + g.size() + (g.size() == 1 ? " message" : " messages") + " that " + (g.size() == 1 ? "is" : "are") + " missing here, while " + present
                    + " others are in both. Lines were removed, or the logging service was stopped for this time.")
                    .at(a.time).with("Missing lines", g.size()).with("From", Text.date(a.time)).with("To", Text.date(b.time)).with("Still in the journal", texts(g))
                    .blind(new BlindSpot(a.time - 1, b.time + 1, log.file.name, true));
        }
    }

    private static String texts(List<Message> g) {
        StringBuilder b = new StringBuilder();
        for (Message m : g.subList(0, Math.min(g.size(), 8))) {
            b.append(b.length() == 0 ? "" : "\n").append(Text.date(m.time)).append("  ").append(m.text.strip());
        }
        return b.append(g.size() > 8 ? "\n... and " + (g.size() - 8) + " more" : "").toString();
    }

    private void removedFromJournal(Map<Long, double[]> entries, double shift) {
        int present = 0;
        int lost = 0;
        double first = 0;
        double last = 0;
        Lines log = null;
        for (Lines l : job.loginLogs) {
            for (int i = 0; i < l.time.length; i++) {
                double t = l.time[i] + shift;
                if (l.key[i] == 0 || t < begin + 5 || t > end - 5 || edge(t) || suppressed.stream().anyMatch(s -> t >= s[0] && t <= s[1])) {
                    continue;
                }
                if (has(entries.get(l.key[i]), t) || has(entries.get(l.key[i]), t - 120)) {
                    present++;
                } else {
                    lost++;
                    first = first == 0 ? t : Math.min(first, t);
                    last = Math.max(last, t);
                    log = l;
                }
            }
        }
        if (present >= 20 && lost > 0 && lost <= Math.max(3, present / 5)) {
            add(log, Rule.JOURNAL_LINES_REMOVED, 0.6, "Linux writes login messages to this log and to the journal. " + lost + " of " + (lost + present) + " lines of the log "
                    + "are not in the journal: they were removed there, or added to the log by hand.").at(first)
                    .with("Lines without entry", lost).with("From", Text.date(first)).with("To", Text.date(last));
        }
    }

    private Finding add(Lines l, Rule rule, double confidence, String text) {
        return job.add(new Finding(rule, l.file.id, l.path, confidence, text));
    }
}
