package org.remnantix.detect;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.remnantix.testdata.Disks.T;
import static org.remnantix.testdata.Disks.text;

import java.nio.file.Files;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import org.junit.AfterClass;
import org.junit.BeforeClass;
import org.junit.Test;
import org.remnantix.testdata.Disks;
import org.remnantix.testdata.JournalFile;
import org.remnantix.testdata.NtfsDisk;
import org.remnantix.testdata.TestCase;

/** The systemd journal, its comparison with the login log, encrypted disks and wiped names. */
public class JournalTest {

    private static final String FOLDER = "/var/log/journal/0123456789abcdef0123456789abcdef/";
    private static final double START = Math.floor(T) + 5000;
    private static TestCase box;

    @BeforeClass
    public static void open() throws Exception {
        box = new TestCase();
    }

    @AfterClass
    public static void close() throws Exception {
        box.close();
    }

    private static Job check(Object... files) throws Exception {
        NtfsDisk d = new NtfsDisk(T);
        for (int i = 0; i < files.length; i += 2) {
            d.file((String) files[i], (byte[]) files[i + 1]);
        }
        Job job = box.check(box.add(d));
        assertTrue(job.notes.toString(), job.notes.stream().noneMatch(n -> n.contains("stopped early")));
        return job;
    }

    private static List<String> rules(Job job) {
        return job.findings.stream().filter(f -> f.confidence >= 0.4).map(f -> f.rule.id()).sorted().toList();
    }

    private static List<String> rules(Object... files) throws Exception {
        return rules(check(files));
    }

    private static double when(int i) {
        return START + 10 + i * 30.0;
    }

    private static String login(int i) {
        return "Accepted publickey for user" + i + " from 10.0.0.7 port " + (40000 + i);
    }

    private static JournalFile add(JournalFile j, int from, int to) {
        for (int i = from; i < to; i++) {
            j.add(when(i), START, "sshd", login(i), "SYSLOG_FACILITY=10");
        }
        return j;
    }

    private static JournalFile normal() {
        return add(new JournalFile(new JournalFile.Numbers()), 0, 200);
    }

    @Test
    public void healthyJournal() throws Exception {
        Job job = check(FOLDER + "system.journal", normal().build());
        assertEquals(List.of(), rules(job));
        assertTrue(job.checked.toString(), job.checked.toString().contains("1 files of the systemd journal with 200 entries"));
    }

    /** A restart that only the journal names explains a pause in auth.log. */
    @Test
    public void restartsExplainPausesInTheLoginLog() throws Exception {
        for (boolean restart : new boolean[] {true, false}) {
            JournalFile j = new JournalFile(new JournalFile.Numbers());
            StringBuilder log = new StringBuilder();
            for (int i = 0; i < 60; i++) {
                double t = START + 10 + i * 30.0 + (i >= 30 ? 200 : 0);
                j.add(t, restart && i >= 30 ? START + 1100 : START, "app", "tick " + i);
                log.append(java.time.Instant.ofEpochSecond((long) t).toString().replace("Z", "+00:00")).append(" pc cron[7]: session opened for user root\n");
            }
            assertEquals(restart ? List.of() : List.of("LOG-PERIODIC-GAP"), rules(FOLDER + "system.journal", j.build(), "/var/log/auth.log", log.toString().getBytes()));
        }
    }

    @Test
    public void missingEntries() throws Exception {
        JournalFile.Numbers n = new JournalFile.Numbers();
        JournalFile j = add(new JournalFile(n), 0, 100);
        n.next += 7;
        add(j, 100, 200);
        Job job = check(FOLDER + "system.journal", j.build());
        assertEquals(List.of("JOURNAL-GAP"), rules(job));
        assertEquals("7", job.findings.get(0).evidence.get("Missing entries"));
    }

    @Test
    public void numbersAreSharedWithTheJournalsOfUsers() throws Exception {
        JournalFile.Numbers n = new JournalFile.Numbers();
        JournalFile system = new JournalFile(n);
        JournalFile user = new JournalFile(n);
        for (int i = 0; i < 90; i++) {
            (i % 3 == 1 ? user : system).add(when(i), START, "app", "message " + i);
        }
        byte[] s = system.build();
        assertEquals(List.of(), rules(FOLDER + "system.journal", s, FOLDER + "user-1000.journal", user.build()));
        assertEquals("The user's journal was deleted", List.of("JOURNAL-GAP"), rules(FOLDER + "system.journal", s));
    }

    @Test
    public void aRestartMayLoseNumbers() throws Exception {
        JournalFile.Numbers n = new JournalFile.Numbers();
        JournalFile j = add(new JournalFile(n), 0, 50);
        n.next += 500;
        for (int i = 60; i < 90; i++) {
            j.add(when(i), when(59), "sshd", login(i));
        }
        assertEquals(List.of(), rules(FOLDER + "system.journal", j.build()));
    }

    @Test
    public void alteredAndHiddenEntries() throws Exception {
        byte[] b = normal().build();
        b[Disks.find(b, text("user77 from"))] = 'X';
        assertEquals(List.of("JOURNAL-ALTERED"), rules(FOLDER + "system.journal", b));
        assertEquals(List.of("JOURNAL-HIDDEN"), rules(FOLDER + "system.journal", normal().hide().build()));
        byte[] cut = normal().build();
        Arrays.fill(cut, cut.length / 2, cut.length / 2 + 4000, (byte) 0x55);
        assertTrue(rules(FOLDER + "system.journal", cut).contains("JOURNAL-ALTERED"));
    }

    @Test
    public void clockSetBack() throws Exception {
        JournalFile j = add(new JournalFile(new JournalFile.Numbers()), 0, 100);
        j.behind = 90_000;                                     // the time since the start goes on, the clock shows yesterday
        add(j, 100, 110);
        j.behind = 0;
        assertEquals(List.of("JOURNAL-CLOCK-SET-BACK"), rules(FOLDER + "system.journal", add(j, 110, 200).build()));
        JournalFile.Numbers n = new JournalFile.Numbers();     // Linux begins a new file when the clock goes back
        byte[] old = add(new JournalFile(n), 0, 100).build();
        JournalFile next = new JournalFile(n);
        next.behind = 90_000;
        assertEquals(List.of("JOURNAL-CLOCK-SET-BACK"), rules(FOLDER + "system@0001-0001.journal", old, FOLDER + "system.journal", add(next, 100, 200).build()));
        JournalFile sleep = add(new JournalFile(new JournalFile.Numbers()), 0, 100);
        sleep.behind = -90_000;                                // a sleeping computer: the clock is ahead afterwards
        assertEquals(List.of(), rules(FOLDER + "system.journal", add(sleep, 100, 200).build()));
    }

    /** A PC whose clock is five hours ahead until Linux asks a time server, as with Windows and Linux on one PC. */
    @Test
    public void linuxCorrectsItsOwnClock() throws Exception {
        for (String service : new String[] {"systemd-timesyncd", "bash"}) {
            JournalFile.Numbers n = new JournalFile.Numbers();
            JournalFile a = new JournalFile(n);
            JournalFile b = new JournalFile(n);
            b.behind = 5 * 3600;
            StringBuilder log = new StringBuilder();
            for (int i = 0; i < 100; i++) {
                JournalFile j = i < 5 ? a : b;
                if (i == 5) {
                    j.add(when(5) - 1, START, service, "Initial clock synchronization to Thu 2026-05-28 23:00:00 UTC.");
                }
                j.add(when(i), START, "sshd", login(i), "SYSLOG_FACILITY=10");
                log.append(line(i, i < 5 ? 0 : -5 * 3600));
            }
            List<String> found = rules(FOLDER + "system@0001-0001.journal", a.build(), FOLDER + "system.journal", b.build(), "/var/log/auth.log", text(log.toString()));
            assertEquals(service.equals("bash") ? List.of("JOURNAL-CLOCK-SET-BACK", "LOG-TIME-REVERSAL") : List.of(), found);
        }
    }

    @Test
    public void stoppedLoggerAndCommands() throws Exception {
        JournalFile j = add(new JournalFile(new JournalFile.Numbers()), 0, 50);
        j.add(when(50), START, "systemd", "Stopped rsyslog.service - System Logging Service.");
        j.add(when(50) + 1, START, "sudo", "     eve : TTY=pts/0 ; PWD=/home/eve ; USER=root ; COMMAND=/usr/bin/journalctl --rotate --vacuum-time=1s");
        add(j, 51, 100);
        assertEquals(List.of("HIST-AF-COMMAND", "LOGGER-STOPPED"), rules(FOLDER + "system.journal", j.build()));
        JournalFile k = add(new JournalFile(new JournalFile.Numbers()), 0, 50);
        k.add(when(50), START, "systemd", "Stopped rsyslog.service - System Logging Service.");
        k.add(when(50) + 2, START, "systemd", "Started rsyslog.service - System Logging Service.");
        assertEquals("Only an update", List.of(), rules(FOLDER + "system.journal", add(k, 51, 100).build()));
    }

    private static String line(int i, double shift) {
        return Instant.ofEpochSecond((long) (when(i) + shift)).toString().replace("Z", "+00:00") + " pc sshd[" + (900 + i) + "]: " + login(i) + "\n";
    }

    @Test
    public void linesRemovedFromTheLoginLog() throws Exception {
        StringBuilder all = new StringBuilder();
        StringBuilder cut = new StringBuilder();
        for (int i = 0; i < 200; i++) {
            all.append(line(i, 0));
            cut.append(i >= 80 && i < 84 ? "" : line(i, 0));
        }
        byte[] journal = normal().build();
        assertEquals(List.of(), rules(FOLDER + "system.journal", journal, "/var/log/auth.log", text(all.toString())));
        Job job = check(FOLDER + "system.journal", journal, "/var/log/auth.log", text(cut.toString()));
        assertTrue(rules(job).toString(), rules(job).contains("LOG-LINES-REMOVED"));
        String still = job.findings.stream().filter(f -> f.rule.id().equals("LOG-LINES-REMOVED")).findFirst().orElseThrow().evidence.get("Still in the journal");
        assertTrue(still, still.contains("user80 ") && still.contains("user83 ") && !still.contains("user84 "));
    }

    @Test
    public void linesRemovedFromTheJournal() throws Exception {
        StringBuilder all = new StringBuilder();
        for (int i = 0; i < 200; i++) {
            all.append(line(i, 0));
        }
        JournalFile.Numbers n = new JournalFile.Numbers();     // written anew, so the numbers have no gap
        byte[] journal = add(add(new JournalFile(n), 0, 80), 84, 200).build();
        assertEquals(List.of("JOURNAL-LINES-REMOVED"), rules(FOLDER + "system.journal", journal, "/var/log/auth.log", text(all.toString())));
    }

    @Test
    public void aLogInLocalTime() throws Exception {
        StringBuilder local = new StringBuilder();
        for (int i = 0; i < 200; i++) {
            local.append(line(i, 5 * 3600));
        }
        assertTrue(rules(FOLDER + "system.journal", normal().build(), "/var/log/auth.log", text(local.toString().replace("+00:00", "")))
                .stream().noneMatch(r -> r.contains("LINES-REMOVED")));
    }

    @Test
    public void encryptedAndUnknownDisks() throws Exception {
        for (String[] kind : new String[][]{{"-FVE-FS-", "3", "BitLocker"}, {"LUKS\u0000\u0001", "0", "LUKS"}, {"XFSB", "0", "XFS"}, {"_BHRfS_M", "65600", "Btrfs"}}) {
            byte[] b = new byte[4 << 20];
            byte[] sign = text(kind[0]);
            System.arraycopy(sign, 0, b, Integer.parseInt(kind[1]), sign.length);
            // A disk without partitions is refused by Autopsy itself, which says why.
            java.nio.file.Path part = Files.write(box.folder.resolve("part" + System.nanoTime() + ".img"), b);
            Job second = box.check(box.add(Disks.partitions(box.folder.resolve("disk" + System.nanoTime() + ".img"),
                    Disks.linux("clean", box.folder.resolve("linux" + System.nanoTime() + ".img")), part)));
            assertTrue(kind[2] + second.notes, !second.complete && second.notes.toString().contains("Partition") && second.notes.toString().contains(kind[2]));
        }
        byte[] random = new byte[72 << 10];
        new Random(1).nextBytes(random);
        assertTrue(DiskCheck.random(random));
        assertTrue(!DiskCheck.random(new byte[72 << 10]));
    }

    @Test
    public void wipedNames() throws Exception {
        long source = box.add(Disks.linux("clean", box.folder.resolve("wiped.img")));
        assertEquals(1, box.sql("UPDATE tsk_files SET dir_flags = 2, name = 'ZZZZZZ.ZZZ' WHERE name = 'f0.txt' AND data_source_obj_id = " + source));
        assertEquals(List.of("WIPED-NAME"), rules(box.check(source)));
    }
}
