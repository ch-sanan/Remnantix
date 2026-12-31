package org.remnantix.detect;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.remnantix.testdata.Disks.ATTACK;
import static org.remnantix.testdata.Disks.EVENTLOG;
import static org.remnantix.testdata.Disks.HISTORY;
import static org.remnantix.testdata.Disks.LOGS;
import static org.remnantix.testdata.Disks.T;
import static org.remnantix.testdata.Disks.text;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Path;
import java.util.List;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.junit.AfterClass;
import org.junit.BeforeClass;
import org.junit.Test;
import org.remnantix.core.Finding;
import org.remnantix.core.Rule;
import org.remnantix.testdata.Disks;
import org.remnantix.testdata.EvtxFile;
import org.remnantix.testdata.NtfsDisk;
import org.remnantix.testdata.TestCase;

/** Every Windows check on a disk of its own, read by Autopsy's engine. */
public class WindowsTest {

    private static TestCase box;

    @BeforeClass
    public static void open() throws Exception {
        box = new TestCase();
    }

    @AfterClass
    public static void close() throws Exception {
        box.close();
    }

    private static Job check(NtfsDisk d) throws Exception {
        Job job = box.check(box.add(d));
        assertTrue(job.notes.toString(), job.notes.stream().noneMatch(n -> n.contains("stopped early")));
        return job;
    }

    /** The healthy disk with one change. */
    private static List<String> rules(Consumer<NtfsDisk> change) throws Exception {
        NtfsDisk d = Disks.windows();
        change.accept(d);
        return rules(check(d));
    }

    private static List<String> rules(Job job) {
        return job.findings.stream().map(f -> f.rule.id()).sorted().toList();
    }

    @Test
    public void everyPartitionOfADiskIsChecked() throws Exception {
        List<String> alone = rules(check(Disks.attacked()));
        Path linux = Disks.linux("attacked", box.folder.resolve("linux.img"));
        List<String> expected = Stream.concat(alone.stream(), rules(box.check(box.add(linux))).stream()).sorted().toList();
        Path disk = Disks.partitions(box.folder.resolve("partitions.img"), Disks.windows().write(box.folder.resolve("clean.img")), linux,
                Disks.attacked().write(box.folder.resolve("attacked.img")));
        Job job = box.check(box.add(disk));
        assertEquals(expected, rules(job));
        assertTrue(job.complete);
        assertEquals(job.checked.toString(), 2, job.checked.stream().filter(c -> c.startsWith("NTFS volume")).count());
    }

    private static List<String> system(EvtxFile log) throws Exception {
        return rules(systemJob(log.build()));
    }

    private static Job systemJob(byte[] log) throws Exception {
        return check(Disks.windows(security().build(), log, new EvtxFile().routine("Application", 300, T + 5000).build()));
    }

    private static EvtxFile security() {
        return new EvtxFile().routine("Security", 300, T + 5000);
    }

    private static EvtxFile routine() {
        return new EvtxFile().routine("System", 300, T + 5000);
    }

    private static NtfsDisk withSecurity(byte[] log) {
        return Disks.windows(log, routine().build(), new EvtxFile().routine("Application", 300, T + 5000).build());
    }

    @Test
    public void healthyWindowsIsQuiet() throws Exception {
        Job job = check(Disks.windows());
        assertEquals(job.findings.toString(), 0, job.findings.size());
        assertEquals(job.checked.toString(), 3, job.checked.size());
    }

    @Test
    public void attackedWindowsIsFullyExplained() throws Exception {
        Job job = check(Disks.attacked());
        assertEquals(List.of("EVTX-AF-COMMAND", "EVTX-AUDIT-DISABLED", "EVTX-CHECKSUM", "EVTX-LOG-CLEARED", "EVTX-LOG-CLEARED", "EVTX-RECORD-GAP",
                "NTFS-CHANGED-BEFORE-BIRTH", "NTFS-CREATED-BACKDATED", "NTFS-CREATED-BACKDATED", "PS-AF-COMMAND", "PS-AF-COMMAND", "TOOL-RUN", "USN-SECURE-WIPE",
                "USN-TIMESTAMP-REWOUND", "USN-TIMESTAMP-REWOUND"), rules(job));
        Finding wipe = job.findings.stream().filter(f -> f.rule == Rule.USN_SECURE_WIPE).findFirst().orElseThrow();
        assertEquals("/Users/bob/plan.xlsx", wipe.path);
        Finding gap = job.findings.stream().filter(f -> f.rule == Rule.EVTX_RECORD_GAP).findFirst().orElseThrow();
        assertEquals("7", gap.evidence.get("Missing events"));
        assertEquals(Disks.GAP, gap.blindSpot().from(), 1);
        assertEquals(Disks.GAP + 480, gap.blindSpot().to(), 1);
        assertEquals("Findings must point at the file they are about", "evil.exe", box.db.getAbstractFileById(job.findings.stream()
                .filter(f -> f.rule == Rule.USN_TIMESTAMP_REWOUND).findFirst().orElseThrow().objectId).getName());
    }

    // ---------------------------------------------------------------- NTFS

    @Test
    public void missingJournal() throws Exception {
        assertEquals(List.of("USN-JOURNAL-MISSING"), rules(NtfsDisk::noJournal));
    }

    @Test
    public void restartedJournal() throws Exception {
        NtfsDisk d = Disks.windows();
        d.journalRestarted(T + 5 * 86_400, 1 << 20);
        Job job = check(d);
        assertEquals(List.of("USN-JOURNAL-RECREATED"), rules(job));
        assertEquals(T + 5 * 86_400, job.findings.get(0).blindSpot().to(), 1);
    }

    @Test
    public void journalClockGoesBack() throws Exception {
        assertEquals(List.of("USN-CLOCK-ROLLBACK"), rules(d -> {
            NtfsDisk.Node n = d.find("/Users/bob/doc1.txt");
            d.usn(n, NtfsDisk.EXTEND | NtfsDisk.CLOSE, T + 50_000);
            d.usn(n, NtfsDisk.EXTEND | NtfsDisk.CLOSE, T + 40_000);
        }).stream().filter(r -> !r.equals("USN-TIMESTAMP-REWOUND")).toList());
    }

    @Test
    public void dateInTheFuture() throws Exception {
        double late = TestCase.NOW + 40 * 86_400;
        assertEquals(List.of("NTFS-FUTURE"), rules(d -> d.file("/Users/bob/later.txt", text("x"), NtfsDisk.times(late, late, late, late), null)));
    }

    @Test
    public void deletedLogHistoryAndPrefetch() throws Exception {
        NtfsDisk d = Disks.windows();
        d.usn(6000, 2, d.find(LOGS), "Security.evtx", NtfsDisk.DELETE | NtfsDisk.CLOSE, ATTACK, 2);
        d.usn(6001, 2, d.find(HISTORY.substring(0, HISTORY.lastIndexOf('/'))), "ConsoleHost_history.txt", NtfsDisk.DELETE | NtfsDisk.CLOSE, ATTACK + 1, 3);
        for (int i = 0; i < 25; i++) {
            d.usn(6100 + i, 2, d.find("/Windows/Prefetch"), "APP" + i + ".EXE-0000000" + i % 10 + ".pf", NtfsDisk.DELETE | NtfsDisk.CLOSE, ATTACK + 2, 2);
        }
        assertEquals(List.of("NTFS-EVENTLOG-DELETED", "NTFS-PREFETCH-CLEARED", "NTFS-PS-HISTORY-DELETED"), rules(check(d)));
    }

    @Test
    public void unpackedArchivesAndInstallersAreNotReported() throws Exception {
        List<String> found = rules(d -> {
            for (int i = 0; i < 60; i++) {                     // whole seconds in every date, each file with its own: a zip file
                double old = 1_500_000_000 + i * 86_400;
                double now = T + 12_000 + i / 50.0;
                d.file("/Users/bob/project/file" + i + ".c", text("int x;"), NtfsDisk.times(old, old, now, old), NtfsDisk.times(now, now, now, now));
            }
        });
        assertEquals(List.of(), found);
    }

    /** A program that writes the file, closes it and, after a pause, opens it again to change its dates. */
    private static void written(NtfsDisk d, NtfsDisk.Node n, double start, double closed, double... dates) {
        d.usn(n, NtfsDisk.CREATE, start);
        d.usn(n, NtfsDisk.CREATE | NtfsDisk.EXTEND, start);
        d.usn(n, NtfsDisk.CREATE | NtfsDisk.EXTEND | NtfsDisk.CLOSE, closed);
        for (double t : dates) {
            d.usn(n, NtfsDisk.BASIC_INFO, t);
            d.usn(n, NtfsDisk.BASIC_INFO | NtfsDisk.CLOSE, t);
        }
    }

    private static List<Finding> rewound(Job job) {
        return job.findings.stream().filter(f -> f.rule == Rule.USN_TIMESTAMP_REWOUND).toList();
    }

    /** The order of entries that Windows 11 wrote for PowerShell, robocopy and Expand-Archive on a real NTFS volume. */
    @Test
    public void datesChangedSecondsAfterwardsAreFoundBetweenCopies() throws Exception {
        NtfsDisk d = Disks.windows();
        double t = T + 20_000.25;
        double old = 1_460_448_900;
        for (int i = 0; i < 15; i++) {                         // copies: the dates are set the moment the file is closed
            NtfsDisk.Node n = d.file("/Programs/copy" + i % 3 + "/lib" + i + ".dll", text("dll"), NtfsDisk.times(t, 1_677_666_030 + i, t, t), null);
            written(d, n, t, t + 0.002, t + 0.002);
        }
        // Moving the file afterwards makes the kernel copy the false date, so only the journal still knows.
        NtfsDisk.Node deep = d.file("/Windows/deep.exe", new byte[9000], NtfsDisk.times(old, old, t + 5.1, old), null);
        written(d, deep, t + 3, t + 3.001, t + 5.04, t + 5.05, t + 5.05);
        d.usn(deep, NtfsDisk.RENAME_OLD, t + 5.1);
        d.usn(deep, NtfsDisk.RENAME_NEW, t + 5.1);
        d.usn(deep, NtfsDisk.RENAME_NEW | NtfsDisk.CLOSE, t + 5.1);
        List<Finding> found = rewound(check(d));
        assertEquals(found.toString(), 2, found.size());       // creation and modified date of deep.exe, no copy
        for (Finding f : found) {
            assertEquals("/Windows/deep.exe", f.path);
            assertEquals(0.7, f.confidence, 0);
            assertTrue(f.explanation, f.explanation.contains("on their own, 2 seconds after the file was finished"));
        }
    }

    @Test
    public void slowUnpackingIsNotTampering() throws Exception {
        NtfsDisk d = Disks.windows();
        double t = T + 20_000.25;
        NtfsDisk.Node big = d.file("/Users/bob/big.iso", text("iso"), NtfsDisk.times(t, 1_677_666_030.5, t + 90, t + 90), null);
        written(d, big, t, t + 90, t + 90.01);                 // 90 seconds of writing, then the date from the archive
        List<Finding> found = rewound(check(d));
        assertEquals(1, found.size());
        assertEquals("Only a lead", 0.3, found.get(0).confidence, 0);
        assertTrue(found.get(0).explanation, found.get(0).explanation.contains("as copying or unpacking"));
    }

    @Test
    public void hidingACopiedFileIsNotTampering() throws Exception {
        NtfsDisk d = Disks.windows();
        double t = T + 20_000.25;
        NtfsDisk.Node n = d.file("/Users/bob/photo.jpg", text("jpg"), NtfsDisk.times(1_677_666_020.5, 1_677_666_030.5, t + 900, t), ticks(t));
        d.usn(n, NtfsDisk.CREATE, t);
        d.usn(n, NtfsDisk.CREATE | NtfsDisk.EXTEND, t);
        d.usn(n, NtfsDisk.CREATE | NtfsDisk.EXTEND | NtfsDisk.BASIC_INFO, t);
        d.usn(n, NtfsDisk.CREATE | NtfsDisk.EXTEND | NtfsDisk.BASIC_INFO | NtfsDisk.CLOSE, t);
        d.attributes = 0x22;                                   // "hidden" was switched on much later
        d.usn(n, NtfsDisk.BASIC_INFO, t + 900);
        d.usn(n, NtfsDisk.BASIC_INFO | NtfsDisk.CLOSE, t + 900);
        d.attributes = 0x20;
        List<Finding> found = rewound(check(d));
        assertEquals(2, found.size());
        assertTrue(found.toString(), found.stream().allMatch(f -> f.confidence == 0.3));
    }

    /** Eraser gives a file seven random names before it deletes it. */
    @Test
    public void filesWipedWithRandomNames() throws Exception {
        NtfsDisk d = Disks.windows();
        NtfsDisk.Node folder = d.find("/Users/bob");
        String[] names = {"secret.docx", "k3_Fq=a9.Zb", "Ww0-pLm,2xQ", "9aBcDe+f1Gh", "tR4 zU7iO8p", "q1W2e3R4t5Y", "=mN8bV7cX6z", "L5kJ4hG3fD2"};
        for (int i = 1; i < names.length; i++) {
            d.usn(6000, 2, folder, names[i - 1], NtfsDisk.RENAME_OLD, ATTACK + i / 10.0, 2);
            d.usn(6000, 2, folder, names[i], NtfsDisk.RENAME_NEW, ATTACK + i / 10.0, 2);
            d.usn(6000, 2, folder, names[i], NtfsDisk.RENAME_NEW | NtfsDisk.CLOSE, ATTACK + i / 10.0, 2);
        }
        d.usn(6000, 2, folder, names[7], NtfsDisk.DELETE | NtfsDisk.CLOSE, ATTACK + 1, 2);
        for (int i = 1; i < names.length; i++) {               // a log that gets a new name once a day is not wiped
            d.usn(6001, 2, folder, "app.log." + (i - 1), NtfsDisk.RENAME_OLD, T + i * 86_400, 2);
            d.usn(6001, 2, folder, "app.log." + i, NtfsDisk.RENAME_NEW | NtfsDisk.CLOSE, T + i * 86_400, 2);
        }
        d.usn(6001, 2, folder, "app.log.7", NtfsDisk.DELETE | NtfsDisk.CLOSE, T + 7 * 86_400 + 1, 2);
        d.usn(6002, 2, folder, "private", NtfsDisk.RENAME_OLD, ATTACK + 2, 2);
        for (int i = 1; i < names.length; i++) {               // then its folder
            d.usn(6002, 2, folder, "7cHaRs" + i, NtfsDisk.RENAME_NEW | NtfsDisk.CLOSE, ATTACK + 2, 2);
        }
        d.usn(6002, 2, folder, "7cHaRs7", NtfsDisk.DELETE | NtfsDisk.CLOSE, ATTACK + 2, 2);
        Job job = check(d);
        List<Finding> wiped = job.findings.stream().filter(f -> f.rule == Rule.USN_SECURE_WIPE).toList();
        assertEquals(List.of("/Users/bob/secret.docx", "/Users/bob/private"), wiped.stream().map(f -> f.path).toList());
        assertTrue(wiped.get(0).explanation, wiped.get(0).explanation.contains("renamed 7 times within seconds"));
    }

    /** Windows gives a new file the creation date of a removed one with the same name, for 15 seconds. */
    @Test
    public void replacedFilesKeepTheOldCreationDate() throws Exception {
        for (double pause : new double[] {3, 300}) {
            NtfsDisk d = Disks.windows();
            double t = T + 20_000.25;
            NtfsDisk.Node n = d.file("/Users/bob/list.db", text("db"), NtfsDisk.times(T - 9_000_000.5, t, t, t), ticks(t));
            d.usn(6000, 2, d.find("/Users/bob"), "LIST.db", NtfsDisk.DELETE | NtfsDisk.CLOSE, t - pause, 2);
            written(d, n, t, t + 0.002);
            assertEquals(pause < 15 ? 0 : 2, check(d).findings.size());
        }
    }

    @Test
    public void onlyProgramsCountWhenTheModifiedDateWasNotRenewed() throws Exception {
        NtfsDisk d = Disks.windows();
        double t = T + 20_000.25;
        for (String name : List.of("cache.dat", "tool.exe")) {
            NtfsDisk.Node n = d.file("/Users/bob/" + name, text("x"), NtfsDisk.times(t, t, t, t), null);
            d.usn(n, NtfsDisk.EXTEND, t + 5000);
            d.usn(n, NtfsDisk.EXTEND | NtfsDisk.CLOSE, t + 5000);
        }
        Job job = check(d);
        assertEquals(job.findings.toString(), List.of("/Users/bob/tool.exe"), job.findings.stream().map(f -> f.path).toList());
        assertTrue(job.notes.toString(), job.notes.stream().anyMatch(n -> n.startsWith("1 data files were written")));
    }

    private static long[] ticks(double t) {
        return NtfsDisk.times(t, t, t, t);
    }

    // ---------------------------------------------------------------- event logs

    @Test
    public void missingLog() throws Exception {
        NtfsDisk d = new NtfsDisk(T);
        d.mkdir("/Windows/Prefetch");
        d.file(LOGS + "System.evtx", routine().build());
        d.file(LOGS + "Application.evtx", new EvtxFile().routine("Application", 50, T + 5000).build());
        assertEquals(List.of("EVTX-MISSING"), rules(check(d)));
    }

    @Test
    public void destroyedHeader() throws Exception {
        byte[] log = security().build();
        System.arraycopy(text("nothing to see here"), 0, log, 0, 19);
        assertEquals(List.of("EVTX-HEADER-DESTROYED"), rules(check(withSecurity(log))));
    }

    @Test
    public void unreadableOrEmptyLogsSayNothing() throws Exception {
        assertEquals(List.of(), rules(check(withSecurity(new byte[70_000]))));
        assertEquals(List.of(), rules(check(withSecurity(new byte[0]))));
        assertEquals(List.of(), rules(check(withSecurity(new EvtxFile().build()))));
    }

    @Test
    public void hiddenEvent() throws Exception {
        Job job = check(withSecurity(EvtxFile.hide(security().build(), 20)));
        assertTrue(rules(job).toString(), rules(job).contains("EVTX-HIDDEN-RECORD"));
        assertTrue(rules(job).stream().allMatch(r -> r.equals("EVTX-HIDDEN-RECORD") || r.equals("EVTX-RENUMBERED") || r.equals("EVTX-RECORD-GAP")));
        Finding f = job.findings.stream().filter(x -> x.rule == Rule.EVTX_HIDDEN_RECORD).findFirst().orElseThrow();
        assertEquals("The time of the hidden event", T + 5000 + 60 * 20, f.time(), 1);
    }

    @Test
    public void renumberedEvents() throws Exception {
        byte[] log = new EvtxFile().routine("System", 300, T + 5000).remove(90, 97).build();
        ByteBuffer b = ByteBuffer.wrap(log).order(ByteOrder.LITTLE_ENDIAN);
        for (int chunk = 4096; chunk < log.length; chunk += 65536) {
            for (int r = chunk + 512; r < chunk + b.getInt(chunk + 48); r += b.getInt(r + 4)) {
                b.putLong(r + 8, b.getLong(r + 8) - (b.getLong(r + 8) > 90 ? 7 : 0));
            }
            for (int field = 8; field <= 32; field += 8) {
                b.putLong(chunk + field, b.getLong(chunk + field) - (b.getLong(chunk + field) > 90 ? 7 : 0));
            }
            EvtxFile.repair(log, chunk);
        }
        b.putLong(24, b.getLong(24) - 7);
        java.util.zip.CRC32 crc = new java.util.zip.CRC32();
        crc.update(log, 0, 120);
        b.putInt(124, (int) crc.getValue());
        Job job = systemJob(log);
        assertEquals(List.of("EVTX-RENUMBERED"), rules(job));
        assertTrue(job.findings.get(0).explanation, job.findings.get(0).explanation.contains("by 7"));
    }

    @Test
    public void newestEventsRemoved() throws Exception {
        assertEquals(List.of("EVTX-TAIL-REMOVED"), system(routine().next(340)));
        assertEquals("A log in use has an old header", List.of(), system(routine().next(340).dirty()));
    }

    @Test
    public void timeGoesBack() throws Exception {
        assertEquals(List.of("EVTX-TIME-REVERSAL"), system(routine().routine("System", 50, T - 40_000)));
    }

    @Test
    public void eventServiceDisabled() throws Exception {
        assertEquals(List.of("EVTX-SERVICE-DISABLED"), system(routine().add(ATTACK, 7040, "Service Control Manager", "System", "param1", "Windows Event Log",
                "param2", "auto start", "param3", "disabled", "param4", "EventLog")));
        assertEquals("Another service", List.of(), system(routine().add(ATTACK, 7040, "Service Control Manager", "System", "param1", "Windows Update",
                "param2", "auto start", "param3", "disabled", "param4", "wuauserv")));
    }

    @Test
    public void clockSetBack() throws Exception {
        String kernel = "Microsoft-Windows-Kernel-General";
        assertEquals(List.of("EVTX-CLOCK-SET-BACK"), system(routine().add(ATTACK, 1, kernel, "System", "NewTime", "2026-05-01T10:00:00.0000000Z", "OldTime",
                "2026-05-29T04:46:40.5000000Z")));
        assertEquals("A small correction", List.of(), system(routine().add(ATTACK, 1, kernel, "System", "NewTime", "2026-05-29T04:46:39.0000000Z", "OldTime",
                "2026-05-29T04:46:40.5000000Z")));
    }

    @Test
    public void windowsSetupCorrectsTheClock() throws Exception {
        for (String program : List.of("C:\\Windows\\System32\\oobe\\msoobe.exe", "C:\\Windows\\System32\\rundll32.exe")) {
            byte[] log = security().add(ATTACK, 4616, "Microsoft-Windows-Security-Auditing", "Security", "PreviousTime", "2026-05-29T04:46:40.5000000Z",
                    "NewTime", "2026-05-27T04:46:40.5000000Z", "ProcessName", program).build();
            Job job = check(withSecurity(log));
            assertEquals(List.of("EVTX-CLOCK-SET-BACK"), rules(job));
            assertEquals(program.contains("oobe") ? 0.3 : 0.5, job.findings.get(0).confidence, 0);
        }
    }

    @Test
    public void jumpsBeforeThePcGotItsNameAreNormal() throws Exception {
        Job job = systemJob(new EvtxFile().computer("WIN-SETUP").routine("System", 5, T + 5000).routine("System", 5, T - 40_000_000).computer("PC01")
                .routine("System", 300, T + 6000).build());
        assertEquals(List.of(), rules(job));
        assertTrue(job.notes.toString(), job.notes.stream().anyMatch(n -> n.startsWith("In 1 event logs the time goes back only")));
    }

    @Test
    public void logsClearedByTheManufacturerAreOnlyLeads() throws Exception {
        byte[] log = new EvtxFile().computer("WIN-SETUP").add(T + 100, 1102, EVENTLOG, "Security", "SubjectUserName", "Administrator").computer("PC01")
                .routine("Security", 100, T + 5000).build();
        Job job = check(withSecurity(log));
        assertEquals(List.of("EVTX-LOG-CLEARED"), rules(job));
        assertEquals(0.35, job.findings.get(0).confidence, 0);
        assertEquals("A lead does not open a blind period", null, job.findings.get(0).blindSpot());
    }

    @Test
    public void unfinishedNewestBlockIsNormal() throws Exception {
        byte[] log = routine().dirty().build();
        int last = 4096 + (log.length - 4096) / 65536 * 65536 - 65536;
        log[last + 600] ^= 1;
        assertEquals(List.of(), rules(systemJob(log)));
        byte[] closed = routine().build();
        closed[last + 600] ^= 1;
        assertEquals(List.of("EVTX-CHECKSUM"), rules(systemJob(closed)));
    }

    // ---------------------------------------------------------------- user traces and Autopsy's results

    @Test
    public void emptyPowerShellHistory() throws Exception {
        assertEquals(List.of("PS-HISTORY-EMPTY"), rules(d -> d.file(HISTORY.replace("bob", "eve"), new byte[0])));
    }

    @Test
    public void resultsOfOtherModulesAreUsed() throws Exception {
        long source = box.add(Disks.windows());
        var type = org.sleuthkit.datamodel.BlackboardArtifact.Type.TSK_WEB_SEARCH_QUERY;
        var program = org.sleuthkit.datamodel.BlackboardArtifact.Type.TSK_PROG_RUN;
        var text = org.sleuthkit.datamodel.BlackboardAttribute.Type.TSK_TEXT;
        var name = org.sleuthkit.datamodel.BlackboardAttribute.Type.TSK_PROG_NAME;
        for (String query : List.of("how to clear event logs", "weather tomorrow", "timestomp windows 11")) {
            box.db.getBlackboard().newDataArtifact(type, source, source, List.of(new org.sleuthkit.datamodel.BlackboardAttribute(text, "test", query)), null);
        }
        for (String p : List.of("notepad.exe", "SetMace64.exe", "ccleaner64.exe")) {
            box.db.getBlackboard().newDataArtifact(program, source, source, List.of(new org.sleuthkit.datamodel.BlackboardAttribute(name, "test", p)), null);
        }
        Job job = box.check(source);
        assertEquals(List.of("TOOL-RUN", "TOOL-RUN", "TOOL-TRACE", "TOOL-TRACE"), rules(job));
        assertEquals(1, job.findings.stream().filter(f -> f.confidence >= 0.4).count());
    }

    @Test
    public void cancelStopsAtOnce() throws Exception {
        long source = box.add(Disks.attacked());
        Job job = Analysis.run(box.db, source, TestCase.NOW, () -> true, s -> { });
        assertEquals(0, job.findings.size());
        assertFalse(job.notes.isEmpty());
    }
}
