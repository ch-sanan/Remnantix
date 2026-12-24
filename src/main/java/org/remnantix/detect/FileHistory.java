package org.remnantix.detect;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.StringJoiner;
import java.util.function.BooleanSupplier;
import org.remnantix.core.ByteSource;
import org.remnantix.parse.Mft;
import org.remnantix.parse.UsnJournal;
import org.sleuthkit.datamodel.AbstractFile;
import org.sleuthkit.datamodel.SleuthkitCase;
import org.sleuthkit.datamodel.TskCoreException;

/** Everything NTFS itself still knows about one file. */
public final class FileHistory {

    private static final int MAX_EVENTS = 1000;
    private static final long JOURNAL_LIMIT = 256L << 20;
    private static final Object[][] REASONS = {{0x100, "created"}, {0x1, "content overwritten"}, {0x2, "content added"}, {0x4, "content cut"}, {0x200, "deleted"},
        {0x1000, "renamed from this name"}, {0x2000, "renamed to this name"}, {0x8000, "dates or properties changed"}, {0x800, "permissions changed"},
        {0x10, "stream overwritten"}, {0x20, "stream added to"}, {0x40, "stream cut"}, {0x200000, "stream created, deleted or renamed"}};

    /** One line of the file's journal. */
    public record Event(long ticks, String name, String action) {
    }

    /** Both sets of dates, or null when the file does not lie on NTFS or its record is gone. */
    public final Mft.Times times;
    private final AbstractFile journal;
    private final long record;
    private final int sequence;

    private FileHistory(Mft.Times times, AbstractFile journal, long record, int sequence) {
        this.times = times;
        this.journal = journal;
        this.record = record;
        this.sequence = sequence;
    }

    public static FileHistory of(SleuthkitCase db, AbstractFile file) throws TskCoreException, IOException {
        long fs = file.getFileSystemObjectId().orElse(0L);
        AbstractFile table = null;
        AbstractFile journal = null;
        if (fs > 0) {
            for (AbstractFile f : db.findAllFilesWhere("fs_obj_id = " + fs + " AND (parent_path = '/' AND name = '$MFT' AND meta_addr = 0"
                    + " OR parent_path = '/$Extend/' AND name = '$UsnJrnl:$J') AND " + Job.EXISTING)) {
                if (f.getName().equals("$MFT")) {
                    table = f;
                } else {
                    journal = f;
                }
            }
        }
        if (table == null) {
            return new FileHistory(null, null, 0, 0);
        }
        Mft.Times t = Mft.times(ByteSource.of(table), file.getMetaAddr());
        // Deleting a file raises the number in its record by one; the journal still uses the old one.
        boolean deleted = !Job.exists(file);
        int sequence = t == null ? (int) file.getMetaSeq() : deleted ? t.sequence() - 1 : t.sequence();
        return new FileHistory(t, journal, file.getMetaAddr(), sequence);
    }

    public boolean hasJournal() {
        return journal != null;
    }

    /** Reads the change journal, which can take some seconds. */
    public List<Event> events(BooleanSupplier cancelled) throws IOException {
        List<Event> out = new ArrayList<>();
        int[] before = {0};
        UsnJournal.walk(ByteSource.of(journal), JOURNAL_LIMIT, cancelled, e -> {
            if (e.file != record || e.sequence != sequence) {
                return;
            }
            // NTFS repeats earlier reasons until the file is closed; show each one once.
            int fresh = e.reason & ~UsnJournal.CLOSE & ((before[0] & UsnJournal.CLOSE) == 0 ? ~before[0] : -1);
            before[0] = e.reason;
            if (fresh != 0 && out.size() < MAX_EVENTS) {
                out.add(new Event(e.ticks, e.name(), describe(fresh)));
            }
        });
        return out;
    }

    static String describe(int reason) {
        StringJoiner j = new StringJoiner(", ");
        int known = 0;
        for (Object[] r : REASONS) {
            if ((reason & (Integer) r[0]) != 0) {
                j.add((String) r[1]);
                known |= (Integer) r[0];
            }
        }
        return (reason & ~known) == 0 ? j.toString() : j.add("other change (0x" + Integer.toHexString(reason & ~known) + ")").toString();
    }
}
