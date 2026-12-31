package org.remnantix.detect;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;
import org.remnantix.core.BlindSpot;
import org.remnantix.core.ByteSource;
import org.remnantix.core.Bytes;
import org.remnantix.core.Finding;
import org.remnantix.core.Rule;
import org.remnantix.core.Text;
import org.remnantix.core.Trust;
import org.remnantix.parse.Mft;
import org.remnantix.parse.UsnJournal;
import org.sleuthkit.datamodel.AbstractFile;
import org.sleuthkit.datamodel.TskCoreException;

/**
 * Compares what NTFS says about a file in three places: the visible dates, the kernel's own dates, and the
 * change journal.
 *
 * <p>Old dates are normal on Windows when they come in groups: installers, archives and updates restore the
 * original dates of everything they write. Such groups are only counted.
 */
public final class NtfsCheck {

    static final String LOGS = "/windows/system32/winevt/logs/";
    static final String PREFETCH = "/windows/prefetch/";
    static final String HISTORY = "/psreadline/";
    private static final Set<String> CORE_LOGS = Set.of("security.evtx", "system.evtx", "application.evtx", "windows powershell.evtx",
            "microsoft-windows-powershell%4operational.evtx", "microsoft-windows-sysmon%4operational.evtx");
    private static final Pattern PROGRAM = Pattern.compile(
            ".*\\.(?:exe|dll|sys|com|scr|cpl|msi|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|lnk|jar|py)", Pattern.CASE_INSENSITIVE);
    /** Largest part of a change journal that is read, newest first. */
    private static final long JOURNAL_LIMIT = 1L << 30;
    /** Seconds between closing a finished file and changing its dates: programs that copy need less than NEAR. */
    private static final float NEAR = 1;
    private static final float LATE = 5;
    /** Seconds in which NTFS gives a new file the creation date of a removed one with the same name; normally 15. */
    private static final long TUNNEL = 20;
    /** A program that wipes a file gives it this many new names, within so many seconds, before it deletes it. */
    private static final int WIPE_NAMES = 5;
    private static final double WIPE_TIME = 60;
    private static final int WRITTEN = UsnJournal.CREATE | UsnJournal.OVERWRITE | UsnJournal.EXTEND | UsnJournal.TRUNCATE;

    /** A finding whose file still has to be looked up by its MFT record number. */
    private record Candidate(Rule rule, String title, int record, double confidence, String text, double time, Map<String, String> evidence,
            boolean programsOnly) {
    }

    private record Deleted(String name, long parent, int parentSequence, double time) {
    }

    private static final class Wipe {
        final Set<String> names = new TreeSet<>();
        Deleted original;
        double time;
        double last;
    }

    private static <K, V> Map<K, V> newest(int limit) {
        return new LinkedHashMap<>() {
            private static final long serialVersionUID = 1L;

            @Override
            protected boolean removeEldestEntry(Map.Entry<K, V> e) {
                return size() > limit;
            }
        };
    }

    private final Job job;
    private final AbstractFile table;
    private final long fs;
    private final List<Candidate> candidates = new ArrayList<>();
    /** Files that took the creation date of an earlier file with the same name. */
    private final BitSet inherited = new BitSet();
    private Mft mft;

    private NtfsCheck(Job job, AbstractFile table) {
        this.job = job;
        this.table = table;
        this.fs = table.getFileSystemObjectId().orElse(0L);
    }

    public static void run(Job job) throws TskCoreException {
        for (AbstractFile f : job.files("name = '$MFT' AND parent_path = '/' AND type = 0 AND meta_addr = 0")) {
            if (job.cancelled.getAsBoolean()) {
                return;
            }
            try {
                new NtfsCheck(job, f).volume();
            } catch (IOException e) {
                job.missed("An NTFS volume could not be checked: " + e.getMessage());
            }
        }
    }

    static boolean isWindows(Job job, long fs) throws TskCoreException {
        return job.db.countFilesWhere("data_source_obj_id = " + job.source + " AND fs_obj_id = " + fs
                + " AND LOWER(parent_path) = '/windows/' AND LOWER(name) = 'system32' AND dir_flags = 1") > 0;
    }

    private void volume() throws TskCoreException, IOException {
        mft = Mft.read(ByteSource.of(table), job.cancelled);
        if (mft.skipped > 0) {
            job.missed("Only the first " + mft.count + " files of an NTFS volume were checked: Autopsy has too little memory for "
                    + (mft.count + mft.skipped) + ".");
        }
        if (mft.unread() > 0) {
            job.missed(mft.unread() + " of " + mft.count + " records of an NTFS file table could not be read from the disk.");
        }
        if (mft.torn() > 0) {
            job.notes.add(mft.torn() + " damaged MFT records were skipped.");
        }
        boolean windows = isWindows(job, fs);
        AbstractFile journal = null;
        AbstractFile max = null;
        for (AbstractFile f : job.files("fs_obj_id = " + fs + " AND parent_path = '/$Extend/' AND name IN ('$UsnJrnl:$J', '$UsnJrnl:$Max') AND "
                + Job.EXISTING)) {
            if (f.getName().endsWith("$J")) {
                journal = f;
            } else {
                max = f;
            }
        }
        List<Deleted> gone = new ArrayList<>();
        String size = "";
        if (journal != null) {
            UsnJournal.Summary s = journal(journal, gone);
            size = s.entries() == 0 ? " and an empty change journal"
                    : " and " + s.entries() + " change journal entries from " + Text.date(s.first()) + " to " + Text.date(s.last());
            if (s.cut()) {
                job.notes.add("Only the newest " + (JOURNAL_LIMIT >> 20) + " MB of a change journal were read.");
            }
        }
        visibleTimes();
        if (windows) {
            journalState(journal, max);
        }
        int files = 0;
        for (int i = 0; i < mft.count; i++) {
            files += mft.comparable(i) ? 1 : 0;
        }
        job.checked.add("NTFS volume: both sets of dates of " + files + " files" + size);
        resolve();
        deleted(gone, windows);
    }

    // ---------------------------------------------------------------- the two sets of dates

    private void visibleTimes() {
        int[] typed = new int[mft.count];
        int[] other = new int[mft.count];
        int nTyped = 0;
        int nOther = 0;
        for (int i = 0; i < mft.count; i++) {
            if (mft.comparable(i) && mft.born[i] - mft.created[i] > 2 * Bytes.TICKS) {
                if (exact(i)) {
                    typed[nTyped++] = i;
                } else {
                    other[nOther++] = i;
                }
            }
        }
        typed = Arrays.copyOf(typed, nTyped);
        // Every file with its own old date: that is an unpacked archive.
        Map<Integer, Set<Long>> dates = new HashMap<>();
        for (int i : typed) {
            Set<Long> d = dates.computeIfAbsent(mft.parent[i], k -> new HashSet<>());
            if (d.size() < 3) {
                d.add(mft.created[i]);
            }
        }
        int listed = 0;
        other = Arrays.copyOf(other, nOther + nTyped);
        for (int i : typed) {
            if (dates.get(mft.parent[i]).size() >= 3) {
                other[nOther++] = i;
            } else if (listed++ < Job.LIMIT) {
                dates(Rule.NTFS_CREATED_BACKDATED, i, 0.8, "Windows keeps two creation dates for a file. Any program can change the visible one; "
                        + "only the kernel writes the other. Here the visible one is older, and the created, modified and accessed dates are all "
                        + "the same exact second. Tools that falsify dates write them this way.");
            }
        }
        other = Arrays.copyOf(other, nOther);
        int[] single = Arrays.stream(alone(other)).filter(i -> !inherited.get(i)).toArray();
        Integer[] order = Arrays.stream(single).boxed().toArray(Integer[]::new);
        Arrays.sort(order, Comparator.comparingLong(i -> mft.born[i] - mft.changed[i]));        // changed again much later: first
        for (int i = 0; i < Math.min(order.length, Job.LEADS); i++) {
            dates(Rule.NTFS_CREATED_BACKDATED, order[i], 0.35, "The visible creation date is older than the one the kernel wrote. Unpacking an "
                    + "archive, installing a program or moving a file from another disk also causes this, so on its own it is only a lead.");
        }
        if (nOther > 0) {
            job.notes.add(nOther + " files have a visible creation date older than the kernel's. Installers, archives and copies do this; "
                    + Math.min(order.length, Job.LEADS) + " of them that stand alone are listed as leads.");
        }
        int[] old = new int[mft.count];
        int nOld = 0;
        long late = (long) ((job.now + 300 + Bytes.EPOCH) * Bytes.TICKS);
        int future = 0;
        for (int i = 0; i < mft.count; i++) {
            if (!mft.comparable(i)) {
                continue;
            }
            if (mft.changed[i] > 0 && mft.born[i] - mft.changed[i] > 2 * Bytes.TICKS && mft.born[i] - mft.created[i] > 2 * Bytes.TICKS) {
                old[nOld++] = i;
            }
            if ((mft.born[i] > late || mft.changed[i] > late) && future++ < Job.LEADS) {
                dates(Rule.NTFS_FUTURE, i, 0.5, "The kernel takes these dates from the PC's clock. A date after today means the clock was set "
                        + "forward, or the record was edited.");
            }
        }
        int[] rest = alone(Arrays.copyOf(old, nOld));
        for (int k = 0; k < Math.min(rest.length, Job.LIMIT); k++) {
            int i = rest[k];
            boolean exact = mft.changed[i] % Bytes.TICKS == 0 || mft.created[i] == mft.modified[i] && mft.created[i] == mft.accessed[i];
            dates(Rule.NTFS_CHANGED_BEFORE_BIRTH, i, exact ? 0.8 : 0.45, "Windows updates the 'changed' date by itself, and the usual ways of "
                    + "setting file dates leave it alone. Here it is older than the moment the kernel recorded the file's creation, and so is the "
                    + "visible creation date" + (exact ? ", with values as exact as only tools write them."
                    : ": all dates were replaced by a low-level tool, or the file was moved here from another disk."));
        }
    }

    private boolean exact(int i) {
        long c = mft.created[i];
        return c != 0 && c % Bytes.TICKS == 0 && c == mft.modified[i] && c == mft.accessed[i];
    }

    /** Leaves out files that share the minute or the folder with many others of the list. */
    private int[] alone(int[] list) {
        Map<Long, Integer> minutes = new HashMap<>();
        Map<Integer, Integer> folders = new HashMap<>();
        for (int i : list) {
            minutes.merge(mft.born[i] / (60 * Bytes.TICKS), 1, Integer::sum);
            folders.merge(mft.parent[i], 1, Integer::sum);
        }
        return Arrays.stream(list).filter(i -> minutes.get(mft.born[i] / (60 * Bytes.TICKS)) < Job.BULK
                && folders.get(mft.parent[i]) < Job.BULK).toArray();
    }

    private void dates(Rule rule, int i, double confidence, String text) {
        Map<String, String> e = new LinkedHashMap<>();
        e.put("Visible creation date", Text.exact(mft.created[i]));
        e.put("Real creation date (kernel)", Text.exact(mft.born[i]));
        e.put("Visible modified date", Text.exact(mft.modified[i]));
        e.put("Changed date", Text.exact(mft.changed[i]));
        candidates.add(new Candidate(rule, rule.title, i, confidence, text, Bytes.unix(mft.born[i]), e, false));
    }

    // ---------------------------------------------------------------- change journal

    private void journalState(AbstractFile journal, AbstractFile max) throws IOException {
        if (journal == null) {
            job.add(new Finding(Rule.USN_JOURNAL_MISSING, table.getId(), "/$Extend/$UsnJrnl", 0.6,
                    "Windows keeps a change journal on its system volume. Here it is missing, which is the result of the command "
                    + "'fsutil usn deletejournal'."));
            return;
        }
        byte[] b = max == null ? new byte[0] : ByteSource.of(max).readAll(32);
        if (b.length < 32) {
            return;
        }
        double created = Bytes.unix(Bytes.i64(b, 16));
        long first = Bytes.i64(b, 24);
        double volume = table.getCrtime();
        if (first > 0 && volume > 0 && created > volume + 86_400 && created < job.now) {
            job.add(new Finding(Rule.USN_JOURNAL_RECREATED, journal.getId(), Job.path(journal), 0.5,
                    "The journal is newer than the volume and its numbering does not start at zero, so an earlier journal existed. Deleting it "
                    + "removes the history of file activity. Some disk tools also do this.")
                    .at(created).with("Volume created", Text.date(volume)).with("Journal created", Text.date(created))
                    .blind(new BlindSpot(created - BlindSpot.BEFORE_CLEARING, created, "NTFS change journal", false)));
        }
    }

    private UsnJournal.Summary journal(AbstractFile journal, List<Deleted> gone) throws IOException {
        int n = mft.count;
        int[] before = new int[n];                             // reasons of the file's previous entry
        long[] born = new long[n];
        long[] wrote = new long[n];
        long[] done = new long[n];                             // last entry of a program that wrote the file
        int[] attributes = new int[n];
        Dates dates = new Dates(new long[n], new float[n], new BitSet());
        Map<Long, Wipe> wipes = new HashMap<>();
        Map<Long, Deleted> renamed = newest(20_000);
        Map<Long, Wipe> chains = newest(20_000);
        Map<String, Long> removed = newest(20_000);
        long[] clock = new long[4];                            // previous time, largest step back, before, after
        UsnJournal.Summary summary = UsnJournal.walk(ByteSource.of(journal), JOURNAL_LIMIT, job.cancelled, e -> {
            if (clock[0] - e.ticks > clock[1]) {
                clock[1] = clock[0] - e.ticks;
                clock[2] = clock[0];
                clock[3] = e.ticks;
            }
            clock[0] = e.ticks;
            if ((e.reason & (UsnJournal.RENAME_OLD | UsnJournal.RENAME_NEW)) != 0) {
                rename(e, wipes, renamed);
                chain(e, chains);
            }
            boolean named = (e.reason & (UsnJournal.CREATE | UsnJournal.RENAME_NEW)) != 0;
            boolean leaves = (e.reason & (UsnJournal.DELETE | UsnJournal.RENAME_OLD)) != 0;
            String place = named || leaves ? e.parent + "/" + e.name().toLowerCase(Locale.ROOT) : null;
            Long left = named ? removed.get(place) : null;
            if (leaves) {
                removed.remove(place);
                removed.put(place, e.ticks);
            }
            if ((e.reason & UsnJournal.DELETE) != 0) {
                String name = e.name();
                String low = name.toLowerCase(Locale.ROOT);
                if (low.endsWith(".evtx") || low.endsWith(".pf") || low.endsWith("_history.txt")) {
                    gone.add(new Deleted(name, e.parent, e.parentSequence, e.time()));
                }
                Wipe w = chains.remove(e.key());
                if (w != null && w.names.size() >= WIPE_NAMES && e.time() - w.last <= WIPE_TIME) {
                    wipes.putIfAbsent(e.key(), w);
                }
            }
            if (e.file >= n) {
                return;
            }
            int i = (int) e.file;
            if ((mft.flags[i] & Mft.IN_USE) == 0 || (mft.sequence[i] & 0xFFFF) != e.sequence) {
                return;
            }
            if (left != null && !leaves && e.ticks >= left && e.ticks - left <= TUNNEL * Bytes.TICKS) {
                inherited.set(i);
            }
            // While a file stays open, NTFS repeats every earlier reason in each further entry. Only the first
            // appearance tells when it happened.
            int plain = e.reason & ~UsnJournal.CLOSE;
            boolean known = before[i] != 0;
            boolean session = known && (before[i] & UsnJournal.CLOSE) == 0;
            int fresh = session ? plain & ~before[i] : plain;
            if (!known && (plain & plain - 1) != 0 || !session && (e.reason & UsnJournal.CLOSE) != 0) {
                fresh = 0;
            }
            before[i] = e.reason == 0 ? UsnJournal.CLOSE : e.reason;
            if ((fresh & UsnJournal.CREATE) != 0 && (born[i] == 0 || e.ticks < born[i])) {
                born[i] = e.ticks;
            }
            if ((fresh & (UsnJournal.OVERWRITE | UsnJournal.EXTEND | UsnJournal.TRUNCATE)) != 0) {
                wrote[i] = Math.max(wrote[i], e.ticks);
            }
            if ((e.reason & WRITTEN) != 0) {
                done[i] = e.ticks;
                if ((e.reason & UsnJournal.BASIC_INFO) != 0) {
                    dates.copied.set(i);
                }
            } else if (plain == UsnJournal.BASIC_INFO && fresh == plain && done[i] != 0 && e.attributes == attributes[i]) {
                // Opened only to change its dates; a changed attribute such as "hidden" would show here.
                float gap = (e.ticks - done[i]) / (float) Bytes.TICKS;
                if (gap >= 0 && gap < NEAR) {
                    dates.copied.set(i);
                }
                if (gap >= Math.min(LATE, dates.gap[i]) || gap >= NEAR && dates.set[i] < wrote[i]) {
                    dates.set[i] = e.ticks;
                    dates.gap[i] = gap;
                }
            }
            attributes[i] = e.attributes;
        });
        contradicted(born, dates, mft.created, "creation", "created");
        contradicted(wrote, dates, mft.modified, "modified", "last written");
        if (clock[1] > 120 * Bytes.TICKS) {
            job.add(new Finding(Rule.USN_CLOCK_ROLLBACK, journal.getId(), Job.path(journal), 0.55,
                    "Journal entries are numbered in the order they happen, but between two neighbours the time falls by "
                    + Text.duration(clock[1] / (double) Bytes.TICKS) + ": the clock was set back. Using Windows and Linux on one PC can also "
                    + "cause a jump of whole hours.")
                    .at(Bytes.unix(clock[3])).with("Before", Text.exact(clock[2])).with("After", Text.exact(clock[3])));
        }
        wiped(journal, wipes);
        return summary;
    }

    /**
     * Steps that changed only the dates of a file: when, how many seconds after the file was finished, and the
     * files whose dates were already set by the program that wrote them, as copying and unpacking does.
     */
    private record Dates(long[] set, float[] gap, BitSet copied) {
    }

    private void contradicted(long[] journal, Dates dates, long[] shown, String date, String action) {
        List<Integer> later = new ArrayList<>();
        List<Integer> soon = new ArrayList<>();
        List<Integer> same = new ArrayList<>();
        for (int i = 0; i < mft.count; i++) {
            if (journal[i] != 0 && mft.comparable(i) && shown[i] < journal[i] - 60 * Bytes.TICKS) {
                float gap = dates.set[i] >= journal[i] ? dates.gap[i] : 0;
                (gap >= LATE && (exact(i) || !dates.copied.get(i)) ? later : gap >= NEAR ? soon : same).add(i);
            }
        }
        // A program that copies sets the dates at once, so a much later change counts even in groups.
        for (int i : later.subList(0, Math.min(later.size(), Job.LIMIT))) {
            contradiction(i, 0.85, journal, dates, shown, date, action, "The journal also shows its dates being changed on their own at "
                    + Text.date(Bytes.unix(dates.set[i])) + ": the date was set back afterwards.");
        }
        int[] few = alone(soon.stream().mapToInt(Integer::intValue).toArray());
        for (int k = 0; k < Math.min(few.length, Job.LIMIT); k++) {
            int i = few[k];
            contradiction(i, exact(i) ? 0.7 : date.equals("creation") ? 0.5 : 0.3, journal, dates, shown, date, action,
                    "The journal also shows its dates being changed on their own, " + Text.duration(dates.gap[i]) + " after the file was finished"
                    + (exact(i) ? ", and the created, modified and accessed dates are now all the same exact second. Tools that falsify dates do this."
                    : ". Programs that copy or unpack files usually do this at once, but a slow one can also cause it."));
        }
        boolean creation = date.equals("creation");
        int[] single = Arrays.stream(alone(same.stream().mapToInt(Integer::intValue).toArray()))
                .filter(i -> !creation || !inherited.get(i)).toArray();
        for (int k = 0; k < Math.min(single.length, Job.LIMIT); k++) {
            int i = single[k];
            contradiction(i, 0.3, journal, dates, shown, date, action, dates.copied.get(i)
                    ? "The program that wrote the file also set its dates, as copying or unpacking a file does."
                    : "The journal shows no later step that changed only the dates, so the file was probably copied or unpacked.");
        }
    }

    private void contradiction(int i, double confidence, long[] journal, Dates dates, long[] shown, String date, String action, String why) {
        long set = dates.set[i] >= journal[i] ? dates.set[i] : 0;
        candidates.add(new Candidate(Rule.USN_TIMESTAMP_REWOUND, "The change journal contradicts the " + date + " date", i, confidence,
                "The change journal recorded this file being " + action + " at " + Text.date(Bytes.unix(journal[i])) + ", but its " + date
                + " date now says " + Text.date(Bytes.unix(shown[i])) + ". " + why, Bytes.unix(confidence >= Trust.COUNTS && set != 0 ? set : journal[i]),
                journalEvidence(journal[i], shown[i], set, date), confidence == 0.3 && date.equals("modified") && set == 0 && !dates.copied.get(i)));
    }

    private static Map<String, String> journalEvidence(long real, long shown, long touched, String date) {
        Map<String, String> e = new LinkedHashMap<>();
        e.put("Visible " + date + " date", Text.exact(shown));
        e.put("Real time (change journal)", Text.exact(real));
        if (touched != 0) {
            e.put("Dates changed", Text.exact(touched));
        }
        return e;
    }

    /** SDelete renames a file 26 times (AAAA.AAA, BBBB.BBB, ...) before it deletes it. */
    private static void rename(UsnJournal.Entry e, Map<Long, Wipe> wipes, Map<Long, Deleted> renamed) {
        String name = e.name();
        if (name.length() > 1 && oneLetter(name)) {
            Wipe w = wipes.get(e.key());
            if (w == null && wipes.size() < 100_000) {
                w = new Wipe();
                w.original = renamed.get(e.key());
                w.time = e.time();
                wipes.put(e.key(), w);
            }
            if (w != null && w.names.size() < 40) {
                w.names.add(name);
            }
        } else if (!wipes.containsKey(e.key())) {
            renamed.remove(e.key());
            renamed.put(e.key(), new Deleted(name, e.parent, e.parentSequence, e.time()));
        }
    }

    /** Eraser and similar programs give a file several random names, one right after the other, before they delete it. */
    private static void chain(UsnJournal.Entry e, Map<Long, Wipe> chains) {
        String name = e.name();
        Wipe w = chains.get(e.key());
        if (w == null || e.time() - w.last > WIPE_TIME) {
            w = new Wipe();
            w.original = new Deleted(name, e.parent, e.parentSequence, e.time());
            w.time = e.time();
            chains.remove(e.key());
            chains.put(e.key(), w);
        }
        w.last = e.time();
        if (!name.equals(w.original.name) && w.names.size() < 40) {
            w.names.add(name);
        }
    }

    private static boolean oneLetter(String name) {
        char first = 0;
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c == '.') {
                continue;
            }
            if (first == 0) {
                first = c;
            }
            if (c != first || !Character.isLetterOrDigit(c)) {
                return false;
            }
        }
        return first != 0;
    }

    private void wiped(AbstractFile journal, Map<Long, Wipe> wipes) {
        try {
            List<Map.Entry<Long, Wipe>> found = wipes.entrySet().stream().filter(w -> w.getValue().names.size() >= WIPE_NAMES)
                    .sorted(Comparator.comparingDouble(w -> w.getValue().time)).toList();
            Map<Long, AbstractFile> folders = job.byRecord(fs, wipes.values().stream().filter(w -> w.names.size() >= WIPE_NAMES && w.original != null)
                    .map(w -> w.original.parent).toList());
            for (Map.Entry<Long, Wipe> entry : found.subList(0, Math.min(found.size(), Job.LIMIT))) {
                Wipe w = entry.getValue();
                Deleted o = w.original;
                String folder = o == null ? null : folder(folders, o, wipes);
                String path = o == null ? "unknown name (MFT record " + (entry.getKey() >>> 16) + ")" : (folder == null ? "" : folder) + o.name;
                boolean letters = w.names.stream().allMatch(NtfsCheck::oneLetter);
                job.add(new Finding(Rule.USN_SECURE_WIPE, journal.getId(), path, letters ? 0.95 : 0.8,
                        "The change journal shows '" + path + "' being renamed " + w.names.size() + " times " + (letters
                        ? "to names made of one repeated letter before it was deleted. Sysinternals SDelete does this to hide the original name."
                        : "within seconds before it was deleted. Eraser and similar programs do this to hide the original name."))
                        .title("File was securely wiped: " + (o == null ? "unknown name" : o.name)).at(w.time)
                        .with("Wiped file", path).with("MFT record", entry.getKey() >>> 16).with("Files wiped in total", found.size()));
            }
        } catch (TskCoreException e) {
            job.missed("Wiped files could not be listed: " + e.getMessage());
        }
    }

    /** The same for a folder that was wiped itself. */
    private String folder(Map<Long, AbstractFile> folders, Deleted d, Map<Long, Wipe> wipes) {
        StringBuilder below = new StringBuilder();
        for (int depth = 0; depth < 50; depth++) {
            Wipe w = wipes.get(d.parent << 16 | d.parentSequence);
            if (w == null || w.original == null) {
                String top = folder(folders, d);
                return top == null ? below.length() == 0 ? null : below.toString() : top + below;
            }
            below.insert(0, w.original.name + "/");
            d = w.original;
        }
        return null;
    }

    /** Path of a folder, or null when its MFT record now belongs to something else. */
    private String folder(Map<Long, AbstractFile> folders, Deleted d) {
        AbstractFile f = folders.get(d.parent);
        if (d.parent >= mft.count || (mft.sequence[(int) d.parent] & 0xFFFF) != d.parentSequence || f == null || !Job.exists(f)) {
            return null;
        }
        return d.parent == 5 ? "/" : Job.path(f) + "/";
    }

    // ---------------------------------------------------------------- results

    private void resolve() throws TskCoreException {
        Map<Long, AbstractFile> files = job.byRecord(fs, candidates.stream().map(c -> (long) c.record).toList());
        Map<String, Integer> leads = new HashMap<>();
        int data = 0;
        for (Candidate c : candidates) {
            AbstractFile f = files.get((long) c.record);
            String path = f == null ? "MFT record " + c.record : Job.path(f);
            String low = path.toLowerCase(Locale.ROOT);
            if (c.programsOnly && !PROGRAM.matcher(path).matches()) {
                data++;
                continue;
            }
            double confidence = c.confidence;
            String text = c.text;
            // Unpackers restore every date of the files they put into a user's temporary folder.
            boolean dates = c.rule == Rule.NTFS_CREATED_BACKDATED || c.rule == Rule.NTFS_CHANGED_BEFORE_BIRTH;
            if (dates && confidence > 0.35 && low.contains("/appdata/local/temp/") && (confidence < 0.5 || !PROGRAM.matcher(path).matches())) {
                confidence = 0.35;
                text += " Programs that unpack temporary files do this too.";
            } else if (confidence >= Trust.COUNTS && low.startsWith("/config.msi/") && low.endsWith(".rbf")) {
                confidence = 0.3;
                text += " Windows Installer keeps files here that it replaces or removes, so this is normal.";
            }
            if (confidence < Trust.COUNTS && leads.merge(c.rule + c.title, 1, Integer::sum) > Job.LEADS) {
                continue;
            }
            Finding finding = new Finding(c.rule, f == null ? table.getId() : f.getId(), path, confidence, text).title(c.title).at(c.time);
            c.evidence.forEach(finding::with);
            job.add(finding.with("MFT record", c.record));
        }
        if (data > 0) {
            job.notes.add(data + " data files were written without a new modified date, and nothing set their dates. Windows does this with files that "
                    + "programs keep in memory.");
        }
        if (!inherited.isEmpty()) {
            job.notes.add(inherited.cardinality() + " files replaced a file of the same name within seconds. Windows then keeps the old creation date.");
        }
    }

    /** Event logs, PowerShell history and Prefetch files that were removed. */
    private void deleted(List<Deleted> journal, boolean windows) throws TskCoreException {
        Map<Long, AbstractFile> folders = job.byRecord(fs, journal.stream().map(Deleted::parent).toList());
        Map<String, Double> gone = new LinkedHashMap<>();
        int prefetch = 0;
        double last = 0;
        for (Deleted d : journal) {
            String folder = folder(folders, d);
            if (folder == null) {
                continue;
            }
            if (d.name.toLowerCase(Locale.ROOT).endsWith(".pf")) {
                if (folder.equalsIgnoreCase(PREFETCH)) {
                    prefetch++;
                    last = Math.max(last, d.time);
                }
            } else {
                gone.put(folder + d.name, d.time);
            }
        }
        Map<String, AbstractFile> present = new HashMap<>();
        Map<String, AbstractFile> traces = new HashMap<>();
        for (AbstractFile f : job.files("fs_obj_id = " + fs + " AND type = 0 AND (LOWER(parent_path) = '" + LOGS
                + "' OR LOWER(parent_path) LIKE '%" + HISTORY + "') AND (LOWER(name) LIKE '%.evtx' OR LOWER(name) LIKE '%_history.txt')")) {
            (Job.exists(f) ? present : traces).put(Job.path(f).toLowerCase(Locale.ROOT), f);
        }
        for (AbstractFile f : traces.values()) {
            if (!present.containsKey(Job.path(f).toLowerCase(Locale.ROOT)) && gone.keySet().stream().noneMatch(Job.path(f)::equalsIgnoreCase)) {
                gone.put(Job.path(f), 0.0);
            }
        }
        for (Map.Entry<String, Double> g : gone.entrySet()) {
            String path = g.getKey();
            String low = path.toLowerCase(Locale.ROOT);
            String name = low.substring(low.lastIndexOf('/') + 1);
            AbstractFile now = present.get(low);
            AbstractFile at = now != null ? now : traces.getOrDefault(low, table);
            String how = g.getValue() > 0 ? "The change journal recorded the deletion." : "Autopsy still lists the deleted file.";
            if (low.startsWith(LOGS) && low.lastIndexOf('/') == LOGS.length() - 1 && name.endsWith(".evtx")) {
                boolean core = CORE_LOGS.contains(name);
                Finding f = new Finding(Rule.NTFS_EVENTLOG_DELETED, at.getId(), path,
                        core ? now != null ? 0.7 : 0.8 : name.startsWith("archive-") ? 0.5 : 0.25,
                        how + " Windows never deletes its main logs by itself" + (now != null ? "; the file that exists now was created afterwards." : "."))
                        .at(g.getValue());
                if (core && g.getValue() > 0) {
                    f.blind(new BlindSpot(g.getValue() - BlindSpot.BEFORE_CLEARING, g.getValue(), path.substring(path.lastIndexOf('/') + 1), false));
                }
                job.add(f);
            } else if (low.contains(HISTORY) && name.endsWith("_history.txt")) {
                job.add(new Finding(Rule.NTFS_PS_HISTORY_DELETED, at.getId(), path, 0.7,
                        how + " PowerShell only ever adds to this file.").at(g.getValue()));
            }
        }
        if (windows && prefetch >= 20) {
            long left = job.db.countFilesWhere("data_source_obj_id = " + job.source + " AND fs_obj_id = " + fs + " AND LOWER(parent_path) = '"
                    + PREFETCH + "' AND LOWER(name) LIKE '%.pf' AND dir_flags = 1");
            if (left < 50) {
                job.add(new Finding(Rule.NTFS_PREFETCH_CLEARED, table.getId(), "/Windows/Prefetch", 0.55,
                        prefetch + " Prefetch files, which record the programs that were run, were deleted, and " + left + " remain. Cleaning "
                        + "tools also do this.").at(last).with("Deleted", prefetch).with("Remaining", left));
            }
        }
    }
}
