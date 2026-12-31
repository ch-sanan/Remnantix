package org.remnantix.detect;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.remnantix.core.ByteSource;
import org.remnantix.core.Finding;
import org.remnantix.core.Order;
import org.remnantix.core.Rule;
import org.remnantix.core.Text;
import org.remnantix.parse.Lvm;
import org.remnantix.parse.OwnDisk;
import org.remnantix.parse.OwnDisk.Node;
import org.sleuthkit.datamodel.Content;
import org.sleuthkit.datamodel.Image;
import org.sleuthkit.datamodel.TskCoreException;

/** Opens the XFS and Btrfs parts of a disk, which Autopsy cannot open, checks their file records and passes their logs on to the other checks. */
final class OwnCheck {

    private static final Set<String> SETTINGS = Set.of("timezone", "machine-id");
    /** Changes reach a Btrfs disk every 30 seconds, so dates of neighbours may differ a little. */
    private static final double TOGETHER = 600;
    private static final int MAX_FILES = 20_000_000;

    private final Job job;
    private final Item.Own own;
    private final OwnDisk disk;
    private long files;
    private long[] keys = new long[1024];
    private long[] births = new long[1024];
    private double[] dates = new double[1024];
    private int count;

    private OwnCheck(Job job, Item.Own own) {
        this.job = job;
        this.own = own;
        disk = own.disk;
    }

    static void run(Job job) throws TskCoreException {
        if (!(job.db.getContentById(job.source) instanceof Image image)) {
            return;
        }
        for (DiskCheck.Part p : DiskCheck.unopened(image)) {
            try {
                ByteSource part = p.bytes();
                List<String> elsewhere = new ArrayList<>();
                Map<String, ByteSource> volumes = Lvm.volumes(part, elsewhere);
                if (volumes == null) {
                    open(job, p.content(), part, p.name());
                    continue;
                }
                List<String> closed = new ArrayList<>(elsewhere);
                for (Map.Entry<String, ByteSource> v : volumes.entrySet()) {
                    if (!open(job, p.content(), v.getValue(), p.name() + ", volume " + v.getKey()) && !v.getKey().contains("swap")) {
                        closed.add(v.getKey());
                    }
                }
                job.closed.put(p.content().getId(), closed.isEmpty() ? "" : "These volumes in it could not be opened: " + String.join(", ", closed) + ".");
            } catch (IOException | IndexOutOfBoundsException | NegativeArraySizeException e) {
                job.closed.put(p.content().getId(), "Remnantix could not read it either: " + (e instanceof IOException ? e.getMessage() : "it is damaged") + ".");
            }
        }
    }

    private static boolean open(Job job, Content part, ByteSource bytes, String name) throws IOException {
        OwnDisk d = OwnDisk.open(bytes);
        if (d == null) {
            return false;
        }
        Item.Own own = new Item.Own(d, part.getId());
        job.closed.put(part.getId(), "");
        job.own.add(own);
        new OwnCheck(job, own).check(name);
        return true;
    }

    private void check(String name) throws IOException {
        boolean xfs = disk.type().equals("XFS");
        disk.past(job.cancelled);
        ExtCheck records = new ExtCheck(job, xfs ? "in the log of the file system" : "in an older file list of the file system", xfs ? "xfs_db" : "a hex editor");
        double made = disk.made();
        disk.walk(n -> {
            if (n.isFile()) {
                files++;
                records.file(own.id, disk, n);
                // System images are filled within the first hour with files that keep their original change time.
                if (n.created() > 0 && made > 0 && own.odd.size() < Job.LIMIT
                        && (n.changed() > 0 && n.changed() < n.created() - 2 && n.created() > made + 3600 || n.created() < made - 60)) {
                    own.odd.add(new Item(own, n));
                }
                if (n.born() > 0 && n.created() > 0) {
                    birth(n);
                }
            }
            keep(n);
        }, job.cancelled);
        records.report();
        order();
        job.checked.add(disk.type() + " file system, read by Remnantix itself: " + files + " files, " + disk.copies + " older copies of file records");
        for (String p : disk.problems) {
            job.missed(name + " (" + disk.type() + "): " + p);
        }
    }

    /** Logs, histories and settings, for the checks that follow. */
    private void keep(Node n) {
        String f = n.folder();
        boolean log = f.contains("/log/");
        if (n.isFolder()) {
            if (log && f.endsWith("/log/journal/")) {
                own.folders.put(n.path() + "/", n);
            }
        } else if (f.endsWith("/var/log/") || f.endsWith("/var/log/audit/") || log && f.contains("/log/journal/") || LinuxCheck.HISTORIES.contains(n.name()) || DocCheck.NAMES.matcher(n.name()).matches()
                || f.endsWith("/etc/") && SETTINGS.contains(n.name()) || f.contains("/systemd/") && (n.name().equals("journald.conf") || f.endsWith("/journald.conf.d/"))) {
            own.items.add(new Item(own, n));
        }
    }

    // ---------------------------------------------------------------- order of births

    private void birth(Node n) {
        if (count == MAX_FILES) {
            return;
        }
        if (count == keys.length) {
            keys = Arrays.copyOf(keys, count * 2);
            births = Arrays.copyOf(births, count * 2);
            dates = Arrays.copyOf(dates, count * 2);
        }
        keys[count] = n.key();
        births[count] = n.born();
        dates[count++] = n.created();
    }

    /** Btrfs notes the running number of the write in which a file was made. A creation date that does not fit between its neighbours is false. */
    private void order() throws IOException {
        Integer[] by = new Integer[count];
        Arrays.setAll(by, i -> i);
        Arrays.sort(by, java.util.Comparator.<Integer>comparingLong(i -> births[i]).thenComparingDouble(i -> dates[i]));
        double[] sorted = new double[count];
        Arrays.setAll(sorted, i -> dates[by[i]]);
        double[] off = Order.misplaced(sorted);
        Map<Long, Double> wrong = new HashMap<>();
        for (int i = 0; i < count; i++) {
            if (Math.abs(off[i]) > TOGETHER) {
                wrong.put(keys[by[i]], off[i]);
            }
        }
        if (wrong.isEmpty()) {
            return;
        }
        boolean many = wrong.size() > Job.LEADS;
        int[] listed = new int[1];
        disk.walk(n -> {
            Double by1 = wrong.remove(n.key());
            if (by1 == null || many && listed[0] > 0) {
                return;
            }
            listed[0]++;
            Finding f = job.add(new Finding(Rule.ORDER_BIRTH, own.id, n.path(), many ? 0.45 : 0.75, "Btrfs numbers its writes, and keeps for each file the number of the write "
                    + "that made it. By this number, the file was made " + Text.duration(Math.abs(by1)) + (by1 < 0 ? " later" : " earlier") + " than its creation date says. The clock was "
                    + "changed when the file was made, or the disk was edited directly." + (many ? " The same is true for " + (wrong.size()) + " more files." : "")));
            f.at(n.created() - by1).with("Creation date", Text.date(n.created())).with("Made about", Text.date(n.created() - by1)).with("Number of the write", n.born());
        }, job.cancelled);
    }
}
