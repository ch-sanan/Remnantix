package org.remnantix.parse;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.remnantix.testdata.Disks.T;
import static org.remnantix.testdata.Disks.text;

import java.io.IOException;
import java.lang.reflect.Proxy;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import org.junit.Test;
import org.remnantix.core.ByteSource;
import org.remnantix.core.Rule;
import org.remnantix.core.Text;
import org.remnantix.core.Trust;
import org.remnantix.testdata.Disks;
import org.remnantix.testdata.EvtxFile;
import org.sleuthkit.datamodel.Content;
import org.sleuthkit.datamodel.TskCoreException;

/** The readers of the file formats, with healthy and with damaged input. */
public class ParserTest {

    @Test
    public void eventLog() throws Exception {
        byte[] log = new EvtxFile().routine("Security", 1500, T).add(T + 1e6, 1102, Disks.EVENTLOG, "Security", "SubjectUserName", "eve").build();
        List<Evtx.Event> seen = new ArrayList<>();
        String[] last = new String[3];
        Evtx e = Evtx.read(ByteSource.of(log), () -> false, x -> {
            last[0] = x.get("SubjectUserName");
            last[1] = x.provider();
            last[2] = x.eventId() + " " + x.id;
            seen.add(x);
        });
        assertEquals(1501, e.entries.size());
        assertEquals(1501, seen.size());
        assertEquals(List.of("eve", Disks.EVENTLOG, "1102 1501"), Arrays.asList(last));
        assertTrue("More than one block", e.entries.get(1500).chunk() > 1);
        assertEquals(0, e.bad.size() + e.hidden.size() + e.damaged());
        assertEquals(1502, e.nextRecord);
        assertNull(Evtx.read(ByteSource.of(text("no event log")), () -> false, null));
    }

    @Test
    public void damagedInputNeverBreaksAReader() throws Exception {
        byte[] log = new EvtxFile().routine("Security", 400, T).build();
        Random r = new Random(7);
        for (int round = 0; round < 500; round++) {
            byte[] b = damage(log, r);
            Evtx.read(ByteSource.of(b), () -> false, e -> e.get("x"));
            if (round % 2 == 0) {                              // valid checksums, damaged content: a careful attacker
                for (int c = 4096; c + 65536 <= b.length; c += 65536) {
                    if (org.remnantix.core.Bytes.i32(b, c + 48) >= 512 && org.remnantix.core.Bytes.i32(b, c + 48) <= 65536) {
                        EvtxFile.repair(b, c);
                    }
                }
                Evtx.read(ByteSource.of(b), () -> false, e -> e.get("x"));
            }
            byte[] noise = new byte[r.nextInt(9000)];
            r.nextBytes(noise);
            try {
                Mft.read(ByteSource.of(noise), () -> false);
            } catch (IOException e) {
                assertTrue(e.getMessage(), e.getMessage().contains("MFT"));             // said in words, shown as a note
            }
            UsnJournal.walk(ByteSource.of(noise), 1 << 20, () -> false, e -> e.name());
            TextLog.read(ByteSource.of(noise), ZoneOffset.UTC, T, () -> false);
        }
    }

    private static byte[] damage(byte[] data, Random r) {
        byte[] b = data.clone();
        int n = 1 + r.nextInt(30);
        for (int i = 0; i < n; i++) {
            b[4096 + r.nextInt(r.nextBoolean() ? 3000 : b.length - 4096)] = (byte) (r.nextInt(4) == 0 ? 0xFF : r.nextInt(256));
        }
        return r.nextInt(5) == 0 ? Arrays.copyOf(b, r.nextInt(b.length)) : b;
    }

    @Test
    public void textLogYearChange() throws Exception {
        TextLog l = TextLog.read(ByteSource.of(text("Dec 31 23:59:50 pc cron[1]: a\nJan  1 00:00:10 pc cron[2]: b\n")), ZoneOffset.UTC,
                java.time.Instant.parse("2026-01-02T00:00:00Z").getEpochSecond(), () -> false);
        assertEquals(2, l.size);
        assertEquals(20, l.time[1] - l.time[0], 0);
    }

    @Test
    public void commands() {
        for (String c : List.of("wevtutil cl Security", "wevtutil.exe clear-log System", "Clear-EventLog -LogName Security", "auditpol /clear /y",
                "vssadmin delete shadows /all /quiet", "wmic shadowcopy delete", "fsutil usn deletejournal /d C:", "cipher /w:C:\\", "sdelete64 -p 3 x",
                "del C:\\Windows\\Prefetch\\*.pf", "$(Get-Item a).LastWriteTime = '2020-01-01'", "Remove-Item (Get-PSReadlineOption).HistorySavePath\\ConsoleHost_history.txt",
                "Stop-Service EventLog -Force", "Set-Date -Date '2020-01-01'")) {
            assertEquals(c, 1, Commands.onWindows(c).size());
        }
        for (String c : List.of("wevtutil qe Security /c:5", "Get-EventLog -LogName System", "vssadmin list shadows", "fsutil usn readjournal C:", "cipher /e folder",
                "del notes.txt", "(Get-Item a).LastWriteTime", "if ($f.CreationTime == $x) {}", "Get-Date", "git log", "Get-Service EventLog")) {
            assertEquals(c, List.of(), Commands.onWindows(c));
        }
        for (String c : List.of("history -c", "unset HISTFILE", "shred -u secret", "touch -t 202001010000 x", "touch -r /bin/ls x", "journalctl --vacuum-time=1s",
                "ln -sf /dev/null ~/.bash_history", "debugfs -w /dev/sda1", "date -s 2020-01-01", "systemctl stop rsyslog", "auditctl -e 0")) {
            assertFalse(c, Commands.onLinux(c).isEmpty());
        }
        for (String c : List.of("history | grep ssh", "touch x", "journalctl -u ssh", "date", "ls /var/log", "tail -f /var/log/syslog", "systemctl status rsyslog",
                "ln -s /opt/a /usr/bin/a", "rm -r build", "sed -i s/a/b/ notes")) {
            assertEquals(c, List.of(), Commands.onLinux(c));
        }
        assertTrue(Commands.mentionsTool("how to delete event logs windows 11"));
        assertFalse(Commands.mentionsTool("event tickets berlin"));
    }

    @Test(timeout = 5000)
    public void hugeCommandsAreFast() {
        for (String part : List.of("Win32_ShadowCopy ", "touch a ", "del ", "sed -i ", "ln -s /dev/null ", "a.CreationTime ", "EventLogSession ", "clear hide ")) {
            Commands.onWindows(part.repeat(40_000));
            Commands.onLinux(part.repeat(40_000));
            Commands.mentionsTool(part.repeat(40_000));
        }
    }

    @Test
    public void textForPeople() {
        assertEquals("2026-05-28 20:26:40 UTC", Text.date(1_780_000_000.9));
        assertEquals(1_780_000_000, Text.seconds(Text.date(1_780_000_000.9)), 0);
        assertEquals(0, Text.seconds("invalid date"), 0);
        assertEquals("invalid date", Text.date(1e300));
        assertEquals("a\\u202eb\\u0000&lt;", Text.html("a\u202Eb\0<"));
        assertEquals("119 seconds, 2 minutes, 2 hours, 2 days", Text.duration(119) + ", " + Text.duration(125) + ", " + Text.duration(7300) + ", " + Text.duration(-172_900));
    }

    /** A file of the case that fails some times before it can be read; {@code answer} is what a read returns. */
    private static ByteSource unsteady(int failures, int answer, int[] calls) {
        return ByteSource.of((Content) Proxy.newProxyInstance(ParserTest.class.getClassLoader(), new Class<?>[]{Content.class}, (self, method, args) -> {
            switch (method.getName()) {
                case "getSize":
                    return 100L;
                case "getName":
                    return "a.evtx";
                case "read":
                    if (calls[0]++ < failures) {
                        throw new TskCoreException("Invalid file handle.");
                    }
                    return answer;
                default:
                    throw new AssertionError(method);
            }
        }));
    }

    @Test
    public void aFailedReadIsTriedAgainAndNeverTakenForAnEmptyFile() throws IOException {
        int[] calls = {0};
        assertEquals(100, unsteady(ByteSource.ATTEMPTS - 1, 100, calls).read(0, new byte[100], 100));
        assertEquals(ByteSource.ATTEMPTS, calls[0]);
        String broken = assertThrows(IOException.class, () -> unsteady(1000, 100, new int[1]).read(0, new byte[100], 100)).getMessage();
        assertEquals("a.evtx could not be read: Invalid file handle.", broken);
        String silent = assertThrows(IOException.class, () -> unsteady(0, 0, new int[1]).readAll(100)).getMessage();
        assertTrue(silent, silent.contains("returned no data"));
        assertEquals("Behind the end there is nothing to read", 0, unsteady(0, 0, new int[1]).read(100, new byte[10], 10));
    }

    @Test
    public void oneBadPlaceInTheFileTableDoesNotHideTheRest() throws IOException {
        byte[] head = new byte[48];
        head[0] = 'F';
        head[1] = 'I';
        head[2] = 'L';
        head[3] = 'E';
        ByteSource table = new ByteSource() {
            @Override
            public long size() {
                return 3L * 4096 * 1024;
            }

            @Override
            public int read(long offset, byte[] buffer, int length) throws IOException {
                if (offset == 4096 * 1024) {
                    throw new IOException("bad sector");
                }
                System.arraycopy(head, 0, buffer, 0, Math.min(length, head.length));
                return length;
            }
        };
        Mft m = Mft.read(table, () -> false);
        assertEquals(3 * 4096, m.count);
        assertEquals(4096, m.unread());
    }

    @Test
    public void score() {
        Trust t = new Trust();
        assertEquals("No sign of tampering found", t.verdict(true, true));
        assertEquals("No sign of tampering found, but not everything could be checked", t.verdict(true, false));
        assertTrue(t.verdict(false, true).startsWith("Not checked"));
        t.add(Rule.Technique.TIMES, 0.39);
        assertEquals("A lead does not count", 0, t.tamperScore());
        for (int i = 0; i < 50; i++) {
            t.add(Rule.Technique.TIMES, 0.5);
        }
        assertEquals("Many alike count once", 50, t.tamperScore());
        t.add(Rule.Technique.WIPING, 0.8);
        assertEquals(90, t.tamperScore());
        assertTrue(t.verdict(true, false).startsWith("Tampered"));
    }

    @Test
    public void everyRuleIsExplained() {
        for (Rule r : Rule.values()) {
            assertEquals(r, Rule.of(r.id()));
            assertTrue(r.id(), r.technique.mitre.matches("T\\d{4}(\\.\\d{3})?") && r.title.length() > 10 && r.howToCheck.endsWith("."));
        }
        assertNull(Rule.of("SOMETHING-NEWER"));
    }
}
