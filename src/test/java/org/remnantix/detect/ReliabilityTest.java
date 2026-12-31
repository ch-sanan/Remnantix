package org.remnantix.detect;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import org.junit.Test;
import org.remnantix.core.Finding;
import org.remnantix.testdata.Disks;
import org.remnantix.testdata.RandomDisk;
import org.remnantix.testdata.TestCase;
import org.sleuthkit.datamodel.TskCoreException;

/**
 * No false alarms on healthy disks and no crash on damaged ones. The number of disks can be raised:
 * {@code -Dfirst=100 -Ddisks=50}.
 */
public class ReliabilityTest {

    private static final int FIRST = Integer.getInteger("first", 1);
    private static final int DISKS = Integer.getInteger("disks", 6);

    @Test
    public void healthyDisksRaiseNoAlarm() throws Exception {
        List<String> alarms = new ArrayList<>();
        try (TestCase box = new TestCase()) {
            for (int seed = FIRST; seed < FIRST + DISKS; seed++) {
                Job job = box.check(box.add(RandomDisk.clean(seed)));
                assertTrue("disk " + seed + ": " + job.checked, job.checked.size() >= 3);
                for (Finding f : job.findings) {
                    if (f.confidence >= 0.4) {
                        alarms.add("disk " + seed + ": " + f + " " + f.details());
                    }
                }
            }
        }
        assertEquals(alarms.toString(), 0, alarms.size());
    }

    @Test
    public void damagedDisksAreSurvived() throws Exception {
        int read = 0;
        try (TestCase box = new TestCase()) {
            Path healthy = Disks.attacked().write(box.folder.resolve("whole.img"));
            byte[] whole = Files.readAllBytes(healthy);
            for (int seed = FIRST; seed < FIRST + DISKS; seed++) {
                Random r = new Random(seed);
                byte[] b = whole.clone();
                for (int i = 0; i < 1 << 1 + seed % 8; i++) {  // from a few bytes to some hundred, spared: the boot sector
                    b[4096 + r.nextInt(b.length - 4096)] = (byte) r.nextInt(256);
                }
                int zeros = 8192 + r.nextInt(b.length - 20_000);
                java.util.Arrays.fill(b, zeros, zeros + r.nextInt(5000), (byte) 0);
                Path image = Files.write(box.folder.resolve("damaged" + seed + ".img"), b);
                long source;
                try {
                    source = box.add(image);
                } catch (TskCoreException e) {
                    continue;                                  // too much damage for Autopsy itself
                }
                read++;
                Job job = box.check(source);
                Analysis.activity(job);
                assertTrue("disk " + seed + ": " + job.notes, job.notes.stream().noneMatch(n -> n.contains("stopped early")));
            }
        }
        System.out.println(" (Autopsy could open " + read + " of " + DISKS + " damaged disks)");
        assertTrue(read > 0);
    }
}
