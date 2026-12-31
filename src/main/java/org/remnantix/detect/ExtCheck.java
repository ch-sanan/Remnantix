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
import org.sleuthkit.datamodel.AbstractFile;
import org.sleuthkit.datamodel.FileSystem;
import org.sleuthkit.datamodel.Image;
import org.sleuthkit.datamodel.TskCoreException;
import org.sleuthkit.datamodel.TskData;

/** Compares the file records of ext4 with their older copies in the file system's own journal. */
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

    private final Job job;
    private final FileSystem disk;
    private final ExtJournal journal;
    private final List<Hit> hits = new ArrayList<>();

    private ExtCheck(Job job, FileSystem disk, ExtJournal journal) {
        this.job = job;
        this.disk = disk;
        this.journal = journal;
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
                ExtJournal j = ExtJournal.read(ByteSource.of(fs), job.cancelled);
                if (j == null || j.history.isEmpty()) {
                    continue;
                }
                job.checked.add("Journal of the ext4 file system: " + j.copies + " older copies of " + j.history.size() + " file records from "
                        + Text.date(j.oldest) + " to " + Text.date(j.newest));
                new ExtCheck(job, fs, j).compare();
            } catch (IOException e) {
                job.missed("The journal of an ext4 file system could not be read: " + e.getMessage());
            }
        }
    }

    private void compare() throws IOException, TskCoreException {
        for (Map.Entry<Long, List<Version>> h : journal.history.entrySet()) {
            if (h.getKey() < 11 || job.cancelled.getAsBoolean()) {
                continue;                                      // belongs to the file system itself
            }
            List<Version> v = h.getValue();
            for (int i = 1; i < v.size(); i++) {
                step(h.getKey(), v.get(i - 1), v.get(i));
            }
            if (journal.settled) {
                Version last = v.get(v.size() - 1);
                Version now = journal.onDisk(h.getKey());
                if (now != null && now.links() > 0 && last.links() > 0 && now.owner() == last.owner() && !now.sameTimes(last)) {
                    hits.add(new Hit(h.getKey(), Rule.EXT_EDITED, 0.92, "Linux writes every change of a file record to the journal first. The dates on the disk differ "
                            + "from the newest copy there, so they were changed without Linux, by editing the disk directly (for example with debugfs).", last, now));
                }
            }
        }
        report();
    }

    /** What changed between two copies of the same record. */
    private void step(long number, Version a, Version b) {
        if (!a.isFile() || !b.isFile() || a.owner() != b.owner()) {
            return;
        }
        if (a.created() != b.created() && a.created() > 0 && b.created() > 0) {
            hits.add(new Hit(number, Rule.EXT_EDITED, 0.92, "Linux sets the creation date once and never changes it. The journal holds two copies of this file record with "
                    + "different creation dates, so the disk was edited directly (for example with debugfs).", a, b));
        } else if (b.modified() < a.modified() - 60 && b.changed() > a.changed() && b.changed() - b.created() > SETTLING) {
            // Copying and unpacking set the old date right after the file was made; later there is little reason for it.
            boolean onlyDate = a.size() == b.size();
            if (b.changed() - a.modified() < COPYING) {
                hits.add(new Hit(number, Rule.EXT_DATE_SET_BACK, 0.3, "The file was written and in the same moment got an older modified date. Copying over a file does "
                        + "this, and so do the backups that Linux makes of /etc/passwd.", a, b));
                return;
            }
            hits.add(new Hit(number, Rule.EXT_DATE_SET_BACK, onlyDate ? 0.7 : 0.45, "An older copy of this file record in the journal shows a later modified date. "
                    + "The date was set back " + Text.duration(b.changed() - b.created()) + " after the file was created" + (onlyDate
                    ? ", without changing the size, as 'touch' does." : ", together with new content; copying over a file can do this too."), a, b));
        } else if (b.size() < a.size() && b.changed() > a.changed()) {
            hits.add(new Hit(number, Rule.EXT_LOG_CUT, 0.75, null, a, b));
        }
    }

    private void report() throws TskCoreException {
        Map<Long, AbstractFile> files = job.byRecord(disk.getId(), hits.stream().map(Hit::number).toList());
        Map<String, List<Hit>> alike = new HashMap<>();
        for (Hit h : hits) {
            AbstractFile f = files.get(h.number);
            if (f != null && Job.exists(f)) {
                alike.computeIfAbsent(h.rule == Rule.EXT_DATE_SET_BACK ? h.rule + " " + (long) (h.after.changed() / 60) : h.rule.name(), k -> new ArrayList<>()).add(h);
            }
        }
        for (List<Hit> group : alike.values()) {
            Rule rule = group.get(0).rule;
            if (rule == Rule.EXT_DATE_SET_BACK && group.size() > Job.BULK || rule == Rule.EXT_EDITED && group.size() > COMMON) {
                Hit h = group.get(0);
                AbstractFile f = files.get(h.number);
                finding(f, rule, rule == Rule.EXT_EDITED ? 0.5 : 0.3, h.text + " " + group.size() + " files show the same" + (rule == Rule.EXT_EDITED ? "" : " in the same minute")
                        + ", so a program that works on many files may have done it.", h).with("Files", group.size());
                continue;
            }
            for (Hit h : group) {
                AbstractFile f = files.get(h.number);
                if (rule == Rule.EXT_LOG_CUT) {
                    cut(f, h);
                } else {
                    finding(f, rule, h.confidence, h.text, h);
                }
            }
        }
    }

    private void cut(AbstractFile f, Hit h) {
        String name = f.getName();
        boolean log = LOGS.matcher(name).matches() && f.getParentPath().contains("/log/");
        boolean history = HISTORIES.matcher(name).matches() && h.after.size() < h.before.size() / 4;
        if (log || history) {
            job.add(new Finding(history ? Rule.HIST_EMPTY : Rule.EXT_LOG_CUT, f.getId(), Job.path(f), history ? 0.6 : 0.75, "The journal of the file system shows that this file had "
                    + h.before.size() + " bytes and later only " + h.after.size() + ". " + (history ? "The shell only shortens it a little; it was emptied."
                    : "Programs only add to this log, so entries were removed from it.")))
                    .title(history ? "Shell history was emptied" : Rule.EXT_LOG_CUT.title).at(h.after.changed()).with("Size before", h.before.size())
                    .with("Size after", h.after.size()).with("Shortened", Text.date(h.after.changed())).with("Longest version written", Text.date(h.before.written()))
                    .blind(history ? null : new BlindSpot(h.after.changed() - BlindSpot.BEFORE_CLEARING, h.after.changed(), name, false));
        }
    }

    private Finding finding(AbstractFile f, Rule rule, double confidence, String text, Hit h) {
        Version a = h.before;
        Version b = h.after;
        Finding out = job.add(new Finding(rule, f.getId(), Job.path(f), confidence, text)).at(a.modified() != b.modified() ? a.modified() : a.changed());
        if (a.modified() != b.modified()) {
            out.with("Real modified date", Text.date(a.modified())).with("False modified date", Text.date(b.modified()));
        }
        if (a.changed() != b.changed() && rule == Rule.EXT_EDITED) {
            out.with("Real change date", Text.date(a.changed())).with("False change date", Text.date(b.changed()));
        }
        if (a.created() != b.created()) {
            out.with("Real creation date", Text.date(a.created())).with("False creation date", Text.date(b.created()));
        }
        return out.with("Older copy written", Text.date(a.written())).with(rule == Rule.EXT_DATE_SET_BACK ? "Date set back at" : "", rule == Rule.EXT_DATE_SET_BACK
                ? Text.date(b.changed()) : null).with("Record (inode)", h.number);
    }
}
