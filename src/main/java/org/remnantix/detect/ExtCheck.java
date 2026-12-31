package org.remnantix.detect;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import org.remnantix.core.BlindSpot;
import org.remnantix.core.ByteSource;
import org.remnantix.core.Finding;
import org.remnantix.core.Rule;
import org.remnantix.core.Text;
import org.remnantix.parse.ExtJournal;
import org.remnantix.parse.ExtJournal.Version;
import org.remnantix.parse.OwnDisk;
import org.sleuthkit.datamodel.FileSystem;
import org.sleuthkit.datamodel.Image;
import org.sleuthkit.datamodel.TskCoreException;
import org.sleuthkit.datamodel.TskData;

/** Compares file records with their older copies: in the journal of ext4, in the log of XFS, and in the old file lists of Btrfs. */
final class ExtCheck {

    /** Files that programs only add to. */
    private static final Pattern LOGS = Pattern.compile("(?:auth\\.log|secure|syslog|messages|kern\\.log|daemon\\.log|user\\.log|cron|cron\\.log|audit\\.log|wtmp|btmp)");
    private static final Pattern HISTORIES = Pattern.compile("\\.(?:bash|zsh|sh|ash|python)_history");
    /** So many alike have a common reason, for example a program that repairs or enlarges disks. */
    private static final int COMMON = 50;
    private static final double SETTLING = 600;
    /** Seconds between writing a file and setting its date, when one program does both. */
    private static final double COPYING = 2;

    private record Hit(long number, Rule rule, double confidence, String text, Version before, Version after) {
    }

    /** What a finding about a file record says about its file. */
    private record Place(long id, String folder, String name) {
    }

    private final Job job;
    /** Where the older copies are, in words, and a program that shows them. */
    private final String where;
    private final String tool;
    private final List<Hit> hits = new ArrayList<>();
    private final List<Hit> backwards = new ArrayList<>();
    private final Map<Long, Place> places = new HashMap<>();

    ExtCheck(Job job, String where, String tool) {
        this.job = job;
        this.where = where;
        this.tool = tool;
    }

    static void run(Job job) throws TskCoreException {
        if (!(job.db.getContentById(job.source) instanceof Image image)) {
            return;
        }
        for (FileSystem fs : job.db.getImageFileSystems(image)) {
            if (fs.getFsType() != TskData.TSK_FS_TYPE_ENUM.TSK_FS_TYPE_EXT4 || job.cancelled.getAsBoolean()) {
                continue;
            }
            try {
                state(job, fs);
                ExtJournal j = ExtJournal.read(ByteSource.of(fs), job.cancelled);
                if (j == null || j.history.isEmpty()) {
                    continue;
                }
                job.checked.add("Journal of the ext4 file system: " + j.copies + " older copies of " + j.history.size() + " file records from "
                        + Text.date(j.oldest) + " to " + Text.date(j.newest));
                for (double[] b : j.back) {
                    job.clock.add(new Job.Clock(fs.getId(), "-", "Between two transactions in the journal of the ext4 file system", b[0], b[1]));
                }
                new ExtCheck(job, "in the journal", "debugfs").compare(fs, j);
            } catch (IOException e) {
                job.missed("The journal of an ext4 file system could not be read: " + e.getMessage());
            }
        }
    }

    /** Places where Linux itself, or the program that installs it, opens the disk of a system. */
    private static final java.util.Set<String> USUAL = java.util.Set.of("", "/", "/root", "/sysroot", "/new_root", "/realroot", "/target", "/a", "/mnt", "/mnt/sysimage", "/mnt/sysroot");

    private static void state(Job job, FileSystem fs) throws IOException, TskCoreException {
        ExtJournal.State s = ExtJournal.state(ByteSource.of(fs));
        if (s == null || job.files("fs_obj_id = " + fs.getId() + " AND parent_path = '/etc/' AND name = 'machine-id' AND " + Job.EXISTING).isEmpty()) {
            return;                                            // not the disk of a Linux system
        }
        if (!USUAL.contains(s.place())) {
            job.add(new Finding(Rule.OFFLINE_CHANGE, fs.getId(), "-", 0.5, "This is the disk of a Linux system, which opens it as '/'. But the last time it was opened for writing as '" + s.place()
                    + "', so by another system: with a live USB stick, a rescue system or another computer. Nothing in the logs of the disk shows what was done then."))
                    .at(s.opened()).with("Opened for writing", Text.date(s.opened())).with("Opened as", s.place());
        }
        if (s.journal() > 0 && s.made() > 0 && s.journal() > s.made() + 3600) {
            job.add(new Finding(Rule.EXT_JOURNAL_NEW, fs.getId(), "-", 0.7, "The journal of a file system is made together with it. This one was made " + Text.duration(s.journal() - s.made())
                    + " later, so the first one was removed (for example with 'tune2fs -O ^has_journal'), and with it the older copies of the file records."))
                    .at(s.journal()).with("File system made", Text.date(s.made())).with("Journal made", Text.date(s.journal()));
        }
    }

    private void compare(FileSystem disk, ExtJournal journal) throws IOException, TskCoreException {
        for (Map.Entry<Long, List<Version>> h : journal.history.entrySet()) {
            if (h.getKey() < 11 || job.cancelled.getAsBoolean()) {
                continue;                                      // belongs to the file system itself
            }
            List<Version> v = h.getValue();
            Version now = journal.settled ? journal.onDisk(h.getKey()) : null;
            record(h.getKey(), v, now == null ? null : v.get(v.size() - 1), now);
        }
        job.byRecord(disk.getId(), java.util.stream.Stream.concat(hits.stream(), backwards.stream()).map(Hit::number).toList()).forEach((number, f) -> {
            if (Job.exists(f)) {
                places.put(number, new Place(f.getId(), f.getParentPath(), f.getName()));
            }
        });
        report();
    }

    /** A file of a disk that Remnantix reads itself. */
    void file(long id, OwnDisk disk, OwnDisk.Node n) {
        List<Version> h = disk.history.get(n.key());
        Version now = n.version();
        if (h == null || places.containsKey(n.key())) {
            return;
        }
        Version wanted = disk.expected(n);
        int before = hits.size() + backwards.size();
        List<Version> all = h;
        if (wanted == null && now.order() > h.get(h.size() - 1).order()) {
            all = new ArrayList<>(h);                          // the disk itself holds the newest copy
            all.add(now);
        }
        record(n.key(), all, wanted, now);
        if (hits.size() + backwards.size() > before) {
            places.put(n.key(), new Place(id, n.folder(), n.name()));
        }
    }

    /** Compares the copies with each other, and the one that must be on the disk with the one that is there. */
    private void record(long number, List<Version> v, Version wanted, Version now) {
        for (int i = 1; i < v.size(); i++) {
            step(number, v.get(i - 1), v.get(i));
        }
        if (wanted != null && now.links() > 0 && wanted.links() > 0 && now.owner() == wanted.owner() && !now.sameTimes(wanted)) {
            hits.add(new Hit(number, Rule.EXT_EDITED, 0.92, "Linux leaves a copy of every change of a file record " + where + ". The dates on the disk differ from the "
                    + "newest copy there, so they were changed without Linux, by editing the disk directly (for example with " + tool + ").", wanted, now));
        }
    }

    /** What changed between two copies of the same record. */
    private void step(long number, Version a, Version b) {
        if (!a.isFile() || !b.isFile() || a.owner() != b.owner()) {
            return;
        }
        if (a.created() != b.created() && a.created() > 0 && b.created() > 0) {
            hits.add(new Hit(number, Rule.EXT_EDITED, 0.92, "Linux sets the creation date once and never changes it. There are two copies of this file record " + where
                    + " with different creation dates, so the disk was edited directly (for example with " + tool + ").", a, b));
        } else if (b.modified() < a.modified() - 60 && b.changed() > a.changed()) {
            // Copying and unpacking set the old date right after the file was made; later there is little reason for it.
            boolean onlyDate = a.size() == b.size();
            boolean settled = b.changed() - b.created() > SETTLING;
            // A copy of the record that shows the file freshly made (one creation, change and modified date) proves the
            // file once carried the current date. A later record whose modified date is set back to before that creation,
            // with the size unchanged, is a deliberate backdate, not a copy that kept an old date - even moments after the
            // file was made, when the gate above cannot yet tell the two apart.
            boolean freshBackdate = onlyDate && a.created() > 0 && Math.abs(a.modified() - a.created()) < 60
                    && Math.abs(a.changed() - a.created()) < 60 && b.modified() < a.created() - SETTLING;
            if (!settled && !freshBackdate) {
                return;                                        // too soon after creation to tell apart from copying
            }
            if (!freshBackdate && b.changed() - a.modified() < COPYING) {
                hits.add(new Hit(number, Rule.EXT_DATE_SET_BACK, 0.3, "The file was written and in the same moment got an older modified date. Copying over a file does "
                        + "this, and so do the backups that Linux makes of /etc/passwd.", a, b));
                return;
            }
            String since = settled ? "The date was set back " + Text.duration(b.changed() - b.created()) + " after the file was created"
                    : "The file was made and its modified date then set back to before it was created";
            hits.add(new Hit(number, Rule.EXT_DATE_SET_BACK, onlyDate ? 0.7 : 0.45, "An older copy of this file record " + where + " shows a later modified date. "
                    + since + (onlyDate ? ", without changing the size, as 'touch' does." : ", together with new content; copying over a file can do this too."), a, b));
        } else if (b.changed() < a.changed() - 120) {
            backwards.add(new Hit(number, Rule.FS_CLOCK_SET_BACK, 0, null, a, b));
        } else if (b.size() < a.size() && b.changed() > a.changed()) {
            hits.add(new Hit(number, Rule.EXT_LOG_CUT, 0.75, null, a, b));
        }
    }

    void report() {
        for (Hit h : backwards) {
            Place f = places.get(h.number);
            if (f != null) {
                job.clock.add(new Job.Clock(f.id, f.folder + f.name, "Between two copies of this file record " + where, h.before.changed(), h.after.changed()));
            }
        }
        Map<String, List<Hit>> alike = new HashMap<>();
        for (Hit h : hits) {
            if (places.containsKey(h.number)) {
                alike.computeIfAbsent(h.rule == Rule.EXT_DATE_SET_BACK ? h.rule + " " + (long) (h.after.changed() / 60) : h.rule.name(), k -> new ArrayList<>()).add(h);
            }
        }
        for (List<Hit> group : alike.values()) {
            Rule rule = group.get(0).rule;
            if (rule == Rule.EXT_DATE_SET_BACK && group.size() > Job.BULK || rule == Rule.EXT_EDITED && group.size() > COMMON) {
                Hit h = group.get(0);
                Place f = places.get(h.number);
                finding(f, rule, rule == Rule.EXT_EDITED ? 0.5 : 0.3, h.text + " " + group.size() + " files show the same" + (rule == Rule.EXT_EDITED ? "" : " in the same minute")
                        + ", so a program that works on many files may have done it.", h).with("Files", group.size());
                continue;
            }
            for (Hit h : group) {
                Place f = places.get(h.number);
                if (rule == Rule.EXT_LOG_CUT) {
                    cut(f, h);
                } else {
                    finding(f, rule, h.confidence, h.text, h);
                }
            }
        }
    }

    private void cut(Place f, Hit h) {
        String name = f.name;
        boolean log = LOGS.matcher(name).matches() && f.folder.contains("/log/");
        boolean history = HISTORIES.matcher(name).matches() && h.after.size() < h.before.size() / 4;
        if (log || history) {
            job.add(new Finding(history ? Rule.HIST_EMPTY : Rule.EXT_LOG_CUT, f.id, f.folder + name, history ? 0.6 : 0.75, "An older copy of the file record " + where + " shows that this file had "
                    + h.before.size() + " bytes and later only " + h.after.size() + ". " + (history ? "The shell only shortens it a little; it was emptied."
                    : "Programs only add to this log, so entries were removed from it.")))
                    .title(history ? "Shell history was emptied" : Rule.EXT_LOG_CUT.title).at(h.after.changed()).with("Size before", h.before.size())
                    .with("Size after", h.after.size()).with("Shortened", Text.date(h.after.changed())).with("Longest version written", written(h.before))
                    .blind(history ? null : new BlindSpot(h.after.changed() - BlindSpot.BEFORE_CLEARING, h.after.changed(), name, false));
        }
    }

    private Finding finding(Place f, Rule rule, double confidence, String text, Hit h) {
        Version a = h.before;
        Version b = h.after;
        Finding out = job.add(new Finding(rule, f.id, f.folder + f.name, confidence, text)).at(a.modified() != b.modified() ? a.modified() : a.changed());
        if (a.modified() != b.modified()) {
            out.with("Real modified date", Text.date(a.modified())).with("False modified date", Text.date(b.modified()));
        }
        if (a.changed() != b.changed() && rule == Rule.EXT_EDITED) {
            out.with("Real change date", Text.date(a.changed())).with("False change date", Text.date(b.changed()));
        }
        if (a.created() != b.created()) {
            out.with("Real creation date", Text.date(a.created())).with("False creation date", Text.date(b.created()));
        }
        return out.with("Older copy written", written(a)).with(rule == Rule.EXT_DATE_SET_BACK ? "Date set back at" : "", rule == Rule.EXT_DATE_SET_BACK
                ? Text.date(b.changed()) : null).with("Record (inode)", h.number);
    }

    private static String written(Version v) {
        return v.written() > 0 ? Text.date(v.written()) : null;
    }
}
