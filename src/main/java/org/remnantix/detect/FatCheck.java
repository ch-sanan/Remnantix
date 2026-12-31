package org.remnantix.detect;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.remnantix.core.ByteSource;
import org.remnantix.core.Finding;
import org.remnantix.core.Order;
import org.remnantix.core.Rule;
import org.remnantix.core.Text;
import org.remnantix.parse.Fat;
import org.remnantix.parse.Fat.Entry;
import org.remnantix.parse.Fat.Folder;
import org.sleuthkit.datamodel.AbstractFile;
import org.sleuthkit.datamodel.FileSystem;
import org.sleuthkit.datamodel.Image;
import org.sleuthkit.datamodel.TskCoreException;
import org.sleuthkit.datamodel.Volume;

/**
 * Finds false dates on FAT and exFAT. There is only one copy of each date, so it is compared with the order in which the files were written:
 * new files get the next place in the folder and the next free place on the disk.
 */
final class FatCheck {

    private static final double DAY = 86_400;
    /** Differences that a change between summer and winter time explains. */
    private static final double SEASON = 2 * 3600;

    private record Hit(Entry entry, Rule rule, double confidence, String text, double real) {
    }

    private final Job job;
    private final Fat fat;
    private final long id;
    private final List<Entry> files;
    private final List<Hit> hits = new ArrayList<>();

    private FatCheck(Job job, Fat fat, long id) {
        this.job = job;
        this.fat = fat;
        this.id = id;
        files = fat.entries.stream().filter(e -> !e.deleted() && e.created() > 0).toList();
    }

    static void run(Job job) throws TskCoreException {
        if (!(job.db.getContentById(job.source) instanceof Image image)) {
            return;
        }
        for (FileSystem fs : job.db.getImageFileSystems(image)) {
            String type = fs.getFsType().name().replace("TSK_FS_TYPE_", "");
            // The start partition of a PC is filled by installers and start programs, some without a clock.
            boolean start = fs.getParent() instanceof Volume v && v.getDescription().toUpperCase(java.util.Locale.ROOT).contains("EFI");
            if (start || !type.startsWith("FAT") && !type.startsWith("EXFAT") || job.cancelled.getAsBoolean()) {
                continue;
            }
            try {
                Fat fat = Fat.read(ByteSource.of(fs), job.cancelled);
                if (fat == null) {
                    job.missed("A FAT file system could not be read.");
                    continue;
                }
                new FatCheck(job, fat, fs.getId()).check();
            } catch (IOException | IndexOutOfBoundsException e) {
                job.missed("A FAT file system could not be read: " + e.getMessage());
            }
        }
    }

    private void check() throws TskCoreException {
        edited();
        folders();
        Map<Entry, Double> order = order();
        beforeDisk(order);
        report();
        job.checked.add((fat.extended ? "exFAT" : "FAT") + " file system: dates of " + files.size() + " files and folders against the order in which they were written");
        job.notes.add((fat.extended ? "exFAT" : "FAT") + " keeps each date only once. A false modified date is found there only when the document itself, or another file, "
                + "contradicts it.");
    }

    /** exFAT protects each entry with a checksum. Windows, Linux and macOS always renew it. */
    private void edited() {
        for (Entry e : fat.entries) {
            if (e.damaged()) {
                hits.add(new Hit(e, Rule.FAT_EDITED, 0.85, "The checksum of this directory entry is wrong. Windows, Linux and macOS renew it with every change, so the entry was "
                        + "changed directly on the disk, for example with a hex editor.", 0));
            }
        }
    }

    /** A folder notes its creation twice: in the folder above, and inside itself. Programs that set dates change only the first. */
    private void folders() {
        for (Folder f : fat.folders) {
            double seen = f.entry == null ? 0 : f.entry.created();
            if (seen > 0 && f.created > 0 && Math.abs(f.created - seen) > 60) {
                hits.add(new Hit(f.entry, Rule.FAT_FOLDER_DATE, 0.8, "A folder notes its creation date twice: in the folder above it and inside itself. Both are written in the same "
                        + "moment. Programs that change dates only change the one that everybody sees.", f.created));
            }
        }
    }

    /** Files whose creation date fits neither their place in the folder nor their place on the disk. */
    private Map<Entry, Double> order() {
        Map<Entry, Double> onDisk = new HashMap<>();
        List<Entry> placed = files.stream().filter(e -> e.cluster() >= 2).sorted(Comparator.comparingLong(Entry::cluster)).toList();
        double[] off = Order.misplaced(placed.stream().mapToDouble(Entry::created).toArray());
        for (int i = 0; i < off.length; i++) {
            if (Math.abs(off[i]) > SEASON) {
                onDisk.put(placed.get(i), off[i]);
            }
        }
        long exact = files.stream().filter(Entry::exact).count();
        Map<Folder, List<Entry>> byFolder = new LinkedHashMap<>();
        files.forEach(e -> byFolder.computeIfAbsent(e.folder(), k -> new ArrayList<>()).add(e));
        Map<Entry, Double> out = new HashMap<>();
        for (List<Entry> all : byFolder.values()) {
            double[] v = all.stream().mapToDouble(Entry::created).toArray();
            double[] here = Order.misplaced(v);
            for (int i = 0; i < v.length; i++) {
                Entry e = all.get(i);
                double d = here[i];
                if (Math.abs(d) <= SEASON) {
                    continue;
                }
                int against = 0;
                for (int k = 0; k < v.length; k++) {
                    against += d < 0 ? k < i && v[k] > v[i] + SEASON ? 1 : 0 : k > i && v[k] < v[i] - SEASON ? 1 : 0;
                }
                boolean round = e.exact() && exact * 5 < files.size();
                double disk = onDisk.getOrDefault(e, 0.0);
                boolean both = disk * d > 0;
                // A file that was moved keeps its place on the disk; one that was saved again keeps its place in the folder.
                double c = d < 0 ? both ? 0.65 : e.cluster() < 2 && round ? 0.5 : 0 : both && round ? 0.5 : 0;
                if (d > 0 && both && e.created() > job.now + DAY) {
                    c = 0.7;
                }
                if (c == 0) {
                    continue;
                }
                c += d < 0 && both && round ? 0.15 : 0;
                c -= against < 2 ? 0.3 : 0;
                c -= d < 0 && !round && e.modified() > e.created() + DAY ? 0.2 : 0;
                double real = e.created() - d;
                out.put(e, real);
                hits.add(new Hit(e, Rule.FAT_ORDER, c, "New files get the next place in the folder" + (both ? " and the next free place on the disk" : "") + ". By this order, the file was "
                        + "made around " + local(real) + ", but its creation date says " + local(e.created()) + "." + (round ? " Its creation date also has no fractions of a "
                        + "second, unlike those of the other files; programs that set dates leave this trace." : "") + (d > 0 ? "" : " Copy programs that keep the creation date, "
                        + "such as robocopy, can cause this too."), real));
            }
        }
        return out;
    }

    private void beforeDisk(Map<Entry, Double> order) {
        if (fat.named <= 0) {
            return;
        }
        for (Entry e : files) {
            if (e.created() < fat.named - DAY && !order.containsKey(e)) {
                hits.add(new Hit(e, Rule.TS_BEFORE_FS_CREATION, 0.5, "The file was created on this disk before the disk got its name (" + local(fat.named) + "), which usually happens "
                        + "while it is formatted. The disk was renamed later, a copy program kept the creation date, or the date is false.", 0));
            }
        }
    }

    private void report() throws TskCoreException {
        Map<Rule, List<Hit>> byRule = new LinkedHashMap<>();
        hits.forEach(h -> byRule.computeIfAbsent(h.rule, k -> new ArrayList<>()).add(h));
        Map<Long, AbstractFile> known = job.byRecord(id, hits.stream().map(this::number).toList());
        byRule.forEach((rule, list) -> {
            boolean many = list.size() > Job.BULK && list.size() * 10 > (rule == Rule.FAT_FOLDER_DATE ? fat.folders.size() : files.size());
            for (Hit h : many ? list.subList(0, 1) : list.size() > Job.LIMIT ? list.subList(0, Job.LIMIT) : list) {
                AbstractFile f = known.get(number(h));
                Finding out = job.add(new Finding(rule, f != null ? f.getId() : id, f != null ? Job.path(f) : h.entry.path(), many ? 0.3 : h.confidence, h.text + (many ? " " + list.size()
                        + " files show the same, so a copy program that keeps dates is the likely reason." : ""))).at(h.real);
                out.with("Creation date shown", local(h.entry.created())).with("Created about", h.real > 0 ? local(h.real) : null)
                        .with("Place in the folder", h.entry.slot()).with("First cluster", h.entry.cluster()).with("Files", many ? list.size() : null);
            }
        });
    }

    /** The number that Autopsy shows for a directory entry. */
    private long number(Hit h) {
        return (h.entry.address() - fat.area) / 32 + 3;
    }

    /** FAT keeps the local time of the computer that wrote it, without naming the zone. */
    private static String local(double t) {
        return Text.date(t).replace(" UTC", " (local time)");
    }
}
