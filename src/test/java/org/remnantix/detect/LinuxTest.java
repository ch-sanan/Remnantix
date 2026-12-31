package org.remnantix.detect;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.remnantix.testdata.Disks.T;
import static org.remnantix.testdata.Disks.text;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import org.junit.AfterClass;
import org.junit.BeforeClass;
import org.junit.Test;
import org.remnantix.testdata.Disks;
import org.remnantix.testdata.NtfsDisk;
import org.remnantix.testdata.TestCase;

/** Every Linux check: whole ext4 disks, the same disk with other dates, and single log files. */
public class LinuxTest {

    private static final long START = (long) T + 5000;
    private static TestCase box;

    @BeforeClass
    public static void open() throws Exception {
        box = new TestCase();
    }

    @AfterClass
    public static void close() throws Exception {
        box.close();
    }

    private static List<String> rules(long source) {
        Job job = box.check(source);
        assertTrue(job.notes.toString(), job.notes.stream().noneMatch(n -> n.contains("stopped early")));
        return job.findings.stream().filter(f -> f.confidence >= 0.4).map(f -> f.rule.id()).sorted().toList();
    }

    private static long disk(String which) throws Exception {
        return box.add(Disks.linux(which, box.folder.resolve(which + System.nanoTime() + ".img")));
    }

    /** The healthy disk, with other dates for one file. */
    private static List<String> changed(String name, String set) throws Exception {
        long source = disk("clean");
        assertEquals(1, box.sql("UPDATE tsk_files SET " + set + " WHERE name = '" + name + "' AND data_source_obj_id = " + source));
        return rules(source);
    }

    /** A disk that holds just this one file. */
    private static List<String> file(String path, byte[] data) throws Exception {
        NtfsDisk d = new NtfsDisk(T);
        d.file(path, data);
        return rules(box.add(d));
    }

    @Test
    public void healthyLinuxIsQuiet() throws Exception {
        assertEquals(List.of(), rules(disk("clean")));
    }

    @Test
    public void attackedLinux() throws Exception {
        assertEquals(List.of("HIST-AF-COMMAND", "HIST-DEVNULL", "LOG-NUL-REGION", "LOG-PERIODIC-GAP", "TS-CTIME-BEFORE-BIRTH"), rules(disk("attacked")));
    }

    @Test
    public void datesOfFiles() throws Exception {
        assertEquals(List.of("TS-BEFORE-FS-CREATION"), changed("f0.txt", "crtime = 1779990000, ctime = 1780007000"));
        assertEquals(List.of("TS-CTIME-BEFORE-BIRTH"), changed("f0.txt", "ctime = 1780005500"));
        assertEquals("Files of a system image", List.of(), changed("passwd", "crtime = 1780003000, ctime = 1780002000"));
    }

    @Test
    public void datesOfLogs() throws Exception {
        assertEquals(List.of("LOG-MTIME-BEFORE-LAST-ENTRY"), changed("auth.log", "mtime = 1780010000"));
        assertEquals(List.of("LOG-WRITTEN-AFTER-LAST-ENTRY"), changed("auth.log", "mtime = 1780123301 + 5 * 86400"));
        assertEquals(List.of("LOG-NEWER-THAN-CONTENT"), changed("auth.log", "crtime = 1780100000"));
        assertEquals(List.of("LOGIN-MTIME-BEFORE-LAST"), changed("wtmp", "mtime = 1780000100"));
        assertEquals(List.of("LOGIN-FILE-REWRITTEN"), changed("wtmp", "crtime = 1780005000, ctime = 1780005000, mtime = 1780003010"));
    }

    private static String line(long time, String message) {
        return Instant.ofEpochSecond(time).toString().replace("Z", "+00:00") + " pc " + message + "\n";
    }

    @Test
    public void logLines() throws Exception {
        StringBuilder normal = new StringBuilder();
        for (int i = 0; i < 200; i++) {
            normal.append(line(START + i * 97L + i * i % 41, "sshd[" + (900 + i) + "]: Accepted publickey for bob from 10.0.0." + i % 9));
        }
        assertEquals(List.of(), file("/var/log/auth.log", text(normal.toString())));
        assertEquals(List.of("LOG-TIME-REVERSAL"), file("/var/log/auth.log", text(normal + line(START - 90_000, "sshd[1]: Accepted password for eve"))));
        assertEquals(List.of("HIST-AF-COMMAND"), file("/var/log/auth.log", text(normal + line(START + 20_000,
                "sudo:      eve : TTY=pts/0 ; PWD=/home/eve ; USER=root ; COMMAND=/usr/bin/shred -u /var/log/nginx/access.log")))
                .stream().distinct().toList());
        byte[] zeros = text(normal.toString());
        Arrays.fill(zeros, 4000, 4600, (byte) 0);
        assertEquals("The overwritten lines are missing, too", List.of("LOG-NUL-REGION", "LOG-PERIODIC-GAP"), file("/var/log/syslog", zeros));
    }

    @Test
    public void regularMessages() throws Exception {
        StringBuilder all = new StringBuilder();
        StringBuilder cut = new StringBuilder();
        StringBuilder off = new StringBuilder();
        for (int i = 0; i < 100; i++) {
            String s = line(START + i * 600L, "CRON[" + (500 + i) + "]: (root) CMD (run-parts /etc/cron.hourly)");
            all.append(s);
            cut.append(i >= 40 && i < 46 ? "" : s);
            off.append(i >= 40 && i < 46 ? "" : s).append(i == 45 ? line(START + 45 * 600L + 30, "kernel: Linux version 6.8.0-31-generic (buildd@lcy02)") : "");
        }
        assertEquals(List.of(), file("/var/log/syslog", text(all.toString())));
        assertEquals(List.of("LOG-PERIODIC-GAP"), file("/var/log/syslog", text(cut.toString())));
        assertEquals("The computer was switched off", List.of(), file("/var/log/syslog", text(off.toString())));
    }

    /** auth.log does not say when the computer was off or asleep; other logs do. */
    @Test
    public void pausesNamedByAnotherLog() throws Exception {
        for (String other : List.of("systemd[1]: Started cron.service", "kernel: Linux version 6.8.0-31-generic", "kernel: PM: suspend exit")) {
            NtfsDisk d = new NtfsDisk(T);
            StringBuilder logins = new StringBuilder();
            for (int i = 0; i < 100; i++) {
                logins.append(i >= 40 && i < 46 ? "" : line(START + i * 60L, "CRON[" + (500 + i) + "]: pam_unix(cron:session): session opened for user root")
                        + line(START + i * 60L, "CRON[" + (500 + i) + "]: pam_unix(cron:session): session closed for user root"));
            }
            d.file("/var/log/auth.log", text(logins.toString()));
            d.file("/var/log/syslog", text(line(START, "app: one") + line(START + 45 * 60 + 30, other)));
            List<String> found = rules(box.add(d));
            assertEquals(other, List.of(), found);
        }
        StringBuilder cut = new StringBuilder();
        for (int i = 0; i < 100; i++) {
            cut.append(i >= 40 && i < 46 ? "" : line(START + i * 60L, "CRON[1]: session opened for user root") + line(START + i * 60L, "CRON[1]: session closed for user root"));
        }
        assertEquals("Two messages, one gap", List.of("LOG-PERIODIC-GAP"), file("/var/log/auth.log", text(cut.toString())));
    }

    private static byte[] logins(long... times) {
        ByteBuffer b = ByteBuffer.allocate(384 * times.length).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i < times.length; i++) {
            if (times[i] > 0) {
                b.putShort(384 * i, (short) 7).putInt(384 * i + 340, (int) times[i]);
            }
        }
        return b.array();
    }

    @Test
    public void loginRecords() throws Exception {
        assertEquals(List.of(), file("/var/log/wtmp", logins(START, START + 60, START + 7000)));
        assertEquals(List.of("LOGIN-ZEROED-RECORDS"), file("/var/log/wtmp", logins(START, 0, START + 7000)));
        assertEquals(List.of("LOGIN-TIME-REVERSAL"), file("/var/log/btmp", logins(START, START + 9000, START + 100)));
        assertEquals(List.of("LOGIN-PARTIAL-RECORD"), file("/var/log/wtmp", Arrays.copyOf(logins(START, START + 60), 700)));
    }

    @Test
    public void auditNumbers() throws Exception {
        StringBuilder all = new StringBuilder();
        StringBuilder cut = new StringBuilder();
        for (int i = 0; i < 60; i++) {
            String s = "type=USER_CMD msg=audit(" + (START + i * 5) + ".123:" + (1000 + i) + "): pid=1 uid=0\n";
            all.append(s);
            cut.append(i >= 20 && i < 30 ? "" : s);
        }
        assertEquals(List.of(), file("/var/log/audit/audit.log", text(all.toString())));
        assertEquals(List.of("AUDIT-SERIAL-GAP"), file("/var/log/audit/audit.log", text(cut.toString())));
        assertEquals("Numbers start again with the system", List.of(), file("/var/log/audit/audit.log",
                text(all + "type=DAEMON_START msg=audit(" + (START + 900) + ".1:5000): op=start\n")));
    }

    @Test
    public void shellHistories() throws Exception {
        assertEquals(List.of(), file("/home/bob/.bash_history", text("ls\ncd /var/log\ntail -f syslog\nrm notes.txt\ntouch notes.txt\n")));
        assertEquals(List.of("HIST-AF-COMMAND"), file("/home/bob/.bash_history", text("ls\ntouch -d '2020-01-01' notes.txt\n")));
        long source = disk("clean");
        box.sql("UPDATE tsk_files SET size = 0 WHERE name = '.bash_history' AND data_source_obj_id = " + source);
        Job job = box.check(source);
        assertEquals("An empty history is only a lead", List.of("HIST-EMPTY"), job.findings.stream().map(f -> f.rule.id()).toList());
        assertTrue(job.findings.get(0).confidence < 0.4);
    }
}
