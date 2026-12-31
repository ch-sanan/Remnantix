package org.remnantix.detect;

import java.util.List;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import org.remnantix.core.BlindSpot;
import org.remnantix.core.Finding;
import org.remnantix.core.Rule;
import org.remnantix.core.Text;
import org.sleuthkit.datamodel.SleuthkitCase;
import org.sleuthkit.datamodel.TskCoreException;

/** Runs all checks on one data source. */
public final class Analysis {

    private interface Step {
        void run(Job job) throws TskCoreException;
    }

    private record Named(String name, Step step) {
    }

    private static final List<Named> STEPS = List.of(
            new Named("file dates and the change journal", NtfsCheck::run),
            new Named("Windows event logs", EventLogCheck::run),
            new Named("commands and tools", TraceCheck::run),
            new Named("Linux file records", ExtCheck::run),
            new Named("XFS and Btrfs disks", OwnCheck::run),
            new Named("USB sticks (FAT and exFAT)", FatCheck::run),
            new Named("documents", DocCheck::run),
            new Named("the systemd journal", JournalCheck::run),
            new Named("Linux logs", LinuxCheck::run),
            new Named("the journal against the login log", JournalCheck::compare),
            new Named("disk types and wiped names", DiskCheck::run));

    private Analysis() {
    }

    /**
     * @param now      the present, in seconds since 1970
     * @param progress is told what is being checked
     */
    public static Job run(SleuthkitCase db, long source, double now, BooleanSupplier cancelled, Consumer<String> progress) {
        Job job = new Job(db, source, now, cancelled);
        for (Named s : STEPS) {
            if (cancelled.getAsBoolean()) {
                break;
            }
            progress.accept("Checking " + s.name);
            try {
                s.step.run(job);
            } catch (TskCoreException | RuntimeException | OutOfMemoryError e) {      // one bad file must not stop the rest
                job.missed("The check of " + s.name + " stopped early: " + e);
            }
        }
        if (cancelled.getAsBoolean()) {
            job.missed("The check was cancelled, so it is not complete.");
        }
        return job;
    }

    /** Adds a finding for each period in which entries were removed while Autopsy's results show that the PC was used. */
    public static List<Activity> activity(Job job) throws TskCoreException {
        List<BlindSpot> spots = job.findings.stream().filter(f -> f.blindSpot() != null).map(Finding::blindSpot).toList();
        List<Activity> all = Activity.find(job.db, job.source, spots);
        for (Activity a : all) {
            if (!a.spot.removed() || a.items.isEmpty()) {
                continue;
            }
            Finding log = job.findings.stream().filter(f -> a.spot.equals(f.blindSpot())).findFirst().orElseThrow();
            Finding f = new Finding(Rule.BLIND_SPOT_ACTIVITY, log.objectId, log.path, 0.65, "Between " + Text.date(a.spot.from()) + " and "
                    + Text.date(a.spot.to()) + " entries are missing from " + a.spot.source() + ", but Autopsy found " + a.items.size()
                    + (a.items.size() == 1 ? " trace" : " traces") + " of use in the same period. The entries were removed, not simply never written.").at(a.spot.from());
            a.counts().forEach(f::with);
            job.add(f);
        }
        return all;
    }
}
