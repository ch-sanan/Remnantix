package org.remnantix.detect;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BooleanSupplier;
import org.remnantix.core.Finding;
import org.sleuthkit.datamodel.AbstractFile;
import org.sleuthkit.datamodel.SleuthkitCase;
import org.sleuthkit.datamodel.TskCoreException;

/** One data source being checked: its files, and what has been found so far. */
public final class Job {

    /** Findings listed per rule and place; more of the same adds nothing but noise. */
    public static final int LIMIT = 500;
    /** Leads listed per rule. */
    public static final int LEADS = 25;
    /** This many alike in one minute or one folder is an installer or a copy, not a person hiding something. */
    static final int BULK = 8;

    /** Existing entries, without the unused space behind files. */
    static final String EXISTING = "dir_flags = 1 AND type <> 7";

    public final SleuthkitCase db;
    public final long source;
    /** Nothing on the disk can be later than this. */
    public final double now;
    public final BooleanSupplier cancelled;
    public final List<Finding> findings = new ArrayList<>();
    /** Limits of this run, in words for the report. */
    public final List<String> notes = new ArrayList<>();
    /** What was examined, in words for the report. */
    public final List<String> checked = new ArrayList<>();
    /** False when a part could not be examined, so that silence is not taken for a clean disk. */
    public boolean complete = true;

    /** A place where the times that a file system wrote go backwards. */
    record Clock(long id, String path, String system, double before, double after) {
    }

    /** Parts of the disk that Autopsy could not open and Remnantix could, and why others stayed closed. */
    final List<Item.Own> own = new ArrayList<>();
    final Map<Long, String> closed = new HashMap<>();
    final List<Clock> clock = new ArrayList<>();
    /** The system journal and the login logs, for comparing them with each other. */
    JournalCheck journal;
    final List<JournalCheck.Lines> loginLogs = new ArrayList<>();

    public Job(SleuthkitCase db, long source, double now, BooleanSupplier cancelled) {
        this.db = db;
        this.source = source;
        this.now = now;
        this.cancelled = cancelled;
    }

    Finding add(Finding f) {
        findings.add(f);
        return f;
    }

    /** Notes something that should have been examined and was not. */
    void missed(String note) {
        complete = false;
        notes.add(note);
    }

    /** Files of this data source; {@code where} holds only constants and numbers. */
    List<AbstractFile> files(String where) throws TskCoreException {
        return db.findAllFilesWhere("data_source_obj_id = " + source + " AND " + where);
    }

    /** Existing files that fit the condition for Autopsy's database, and those on other disks that fit the test. */
    List<Item> items(String where, java.util.function.Predicate<Item> test) throws TskCoreException {
        List<Item> out = new ArrayList<>();
        for (AbstractFile f : files(where + " AND " + EXISTING)) {
            out.add(new Item(f));
        }
        for (Item.Own o : own) {
            o.items.stream().filter(test).forEach(out::add);
        }
        return out;
    }

    static String path(AbstractFile f) {
        return f.getParentPath() + f.getName();
    }

    static boolean exists(AbstractFile f) {
        return f.isDirNameFlagSet(org.sleuthkit.datamodel.TskData.TSK_FS_NAME_FLAG_ENUM.ALLOC);
    }

    /** The files behind MFT record numbers. One search for many, because the case database has no index for them. */
    Map<Long, AbstractFile> byRecord(long fileSystem, Collection<Long> records) throws TskCoreException {
        Map<Long, AbstractFile> out = new HashMap<>();
        Set<Long> unique = new HashSet<>(records);
        List<Long> all = new ArrayList<>(unique);
        for (int i = 0; i < all.size() && !cancelled.getAsBoolean(); i += 900) {
            StringBuilder list = new StringBuilder();
            for (Long r : all.subList(i, Math.min(all.size(), i + 900))) {
                list.append(list.length() == 0 ? "" : ",").append((long) r);
            }
            for (AbstractFile f : files("fs_obj_id = " + fileSystem + " AND type = 0 AND meta_addr IN (" + list + ")")) {
                if (f.getName().indexOf(':') >= 0 || f.getName().equals(".") || f.getName().equals("..")) {
                    continue;                                  // alternate streams and folder links
                }
                AbstractFile old = out.get(f.getMetaAddr());
                if (old == null || !exists(old) && exists(f)) {
                    out.put(f.getMetaAddr(), f);
                }
            }
        }
        return out;
    }
}
