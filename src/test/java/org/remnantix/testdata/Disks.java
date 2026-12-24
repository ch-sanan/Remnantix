package org.remnantix.testdata;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Arrays;
import java.util.zip.GZIPInputStream;

/** The same small Windows system twice: healthy, and after an intruder has cleaned up. */
public final class Disks {

    /** When the volume was created. */
    public static final double T = 1_780_000_000.1234567;
    /** When the intruder cleaned up. */
    public static final double ATTACK = T + 30000.5;
    /** Start of the eight minutes for which events were taken out of the System log. */
    public static final double GAP = T + 5000 + 60 * 89;
    public static final String LOGS = "/Windows/System32/winevt/Logs/";
    public static final String HISTORY = "/Users/bob/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt";
    public static final String EVENTLOG = "Microsoft-Windows-Eventlog";
    private static final String AUDIT = "Microsoft-Windows-Security-Auditing";
    private static final double FAKE = 1_400_000_000;

    private Disks() {
    }

    public static byte[] text(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static double[] same(double t) {
        return new double[]{t, t, t, t};
    }

    private static long[] ticks(double[] t) {
        return NtfsDisk.times(t[0], t[1], t[2], t[3]);
    }

    /** One disk with several partitions, laid out as Windows does: the first one starts at 1 MB. */
    public static Path partitions(Path target, Path... parts) throws IOException {
        ByteBuffer table = ByteBuffer.allocate(512).order(ByteOrder.LITTLE_ENDIAN);
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        for (int i = 0; i < parts.length; i++) {
            byte[] data = Files.readAllBytes(parts[i]);
            data = Arrays.copyOf(data, (data.length + (1 << 20) - 1) >> 20 << 20);
            int at = 446 + 16 * i;
            table.put(at + 4, (byte) (new String(data, 3, 4, StandardCharsets.ISO_8859_1).equals("NTFS") ? 0x07 : 0x83));
            table.putInt(at + 8, 2048 + body.size() / 512).putInt(at + 12, data.length / 512);
            body.writeBytes(data);
        }
        table.putShort(510, (short) 0xAA55);
        ByteArrayOutputStream all = new ByteArrayOutputStream();
        all.writeBytes(Arrays.copyOf(table.array(), 1 << 20));
        body.writeTo(all);
        return Files.write(target, all.toByteArray());
    }

    public static NtfsDisk windows() {
        return windows(new EvtxFile().routine("Security", 300, T + 5000).build(), new EvtxFile().routine("System", 300, T + 5000).build(),
                new EvtxFile().routine("Application", 300, T + 5000).build());
    }

    public static NtfsDisk windows(byte[] security, byte[] system, byte[] application) {
        NtfsDisk d = new NtfsDisk(T);
        d.mkdir("/Windows/Prefetch");
        d.file(LOGS + "Security.evtx", security);
        d.file(LOGS + "System.evtx", system);
        d.file(LOGS + "Application.evtx", application);
        d.file(HISTORY, text("Get-Process\r\ncd C:\\work\r\ngit status\r\n"));
        for (int i = 0; i < 12; i++) {                         // an installer restores original dates: normal
            d.file("/Program Files/App/lib" + i + ".dll", new byte[500], NtfsDisk.times(1_500_000_000 + i, 1_500_000_000 + i, T + 9000, T + 9000),
                    ticks(same(T + 9000.5 + i / 100.0)));
        }
        d.file("/Users/bob/copied.docx", text("copy"), NtfsDisk.times(T + 9500.7, 1_600_000_000.5, T + 9500.8, T + 9500.8), ticks(same(T + 9500.7)));
        for (int i = 0; i < 40; i++) {
            NtfsDisk.Node n = d.file("/Users/bob/doc" + i + ".txt", text("text " + i));
            d.usn(n, NtfsDisk.CREATE, d.creationTime(n));
            d.usn(n, NtfsDisk.CREATE | NtfsDisk.EXTEND | NtfsDisk.CLOSE, d.creationTime(n) + 0.01);
        }
        return d;
    }

    public static NtfsDisk attacked() throws IOException {
        String[] who = {"SubjectUserName", "mallory", "SubjectDomainName", "PC01"};
        byte[] security = new EvtxFile().add(ATTACK, 1102, EVENTLOG, "Security", who)
                .add(ATTACK + 60, 4688, AUDIT, "Security", "CommandLine", "vssadmin.exe delete shadows /all /quiet")
                .add(ATTACK + 90, 4719, AUDIT, "Security", "SubjectUserName", "mallory", "SubjectUserSid", "S-1-5-21-1", "AuditPolicyChanges", "%%8448")
                .build();
        byte[] system = new EvtxFile().routine("System", 300, T + 5000)
                .add(ATTACK + 120, 104, EVENTLOG, "System", "SubjectUserName", "mallory", "Channel", "Windows PowerShell").remove(90, 97).build();
        byte[] application = new EvtxFile().routine("Application", 300, T + 5000).build();
        int at = find(application, "service 60".getBytes(StandardCharsets.UTF_16LE));
        application[at] = 'X';
        NtfsDisk d = windows(security, system, application);
        d.file(Browser.PATH.replace("Default/History", "Local State"), text("{\"profile\":{\"info_cache\":{\"Default\":{\"name\":\"bob\"}}}}"));
        d.file(Browser.PATH, Browser.history("https://news.example/today", T + 4000, "https://mail.example/inbox", GAP + 200.0,
                "https://share.example/upload", ATTACK - 600, "https://search.example/?q=clear+event+logs", ATTACK - 300));
        double born = T + 29000.25;
        NtfsDisk.Node evil = d.file("/Windows/Temp/evil.exe", text("MZ"), NtfsDisk.times(FAKE, FAKE, born + 60, FAKE), ticks(same(born)));
        d.usn(evil, NtfsDisk.CREATE, born);
        d.usn(evil, NtfsDisk.CREATE | NtfsDisk.EXTEND, born + 0.001);
        d.usn(evil, NtfsDisk.CREATE | NtfsDisk.EXTEND | NtfsDisk.CLOSE, born + 0.002);
        d.usn(evil, NtfsDisk.BASIC_INFO, born + 60);           // later only its properties change
        d.usn(evil, NtfsDisk.BASIC_INFO | NtfsDisk.CLOSE, born + 60.001);
        d.file("/Windows/Temp/deep.exe", text("MZ"), NtfsDisk.times(FAKE + .5, FAKE + .7, FAKE + .9, FAKE + .1), ticks(same(born + 900)));
        NtfsDisk.Node bob = d.find("/Users/bob");
        d.usn(5000, 3, bob, "plan.xlsx", NtfsDisk.RENAME_OLD, ATTACK + 10, 2);
        for (char c = 'A'; c <= 'Z'; c++) {
            String name = String.valueOf(c).repeat(4);
            d.usn(5000, 3, bob, name + "." + name, NtfsDisk.RENAME_NEW | NtfsDisk.CLOSE, ATTACK + 11, 2);
        }
        d.usn(5000, 3, bob, "ZZZZ.ZZZZ", NtfsDisk.DELETE | NtfsDisk.CLOSE, ATTACK + 12, 2);
        d.file("/Windows/Prefetch/SDELETE64.EXE-1A2B3C4D.pf", text("MAM"));
        d.file(HISTORY.replace("bob", "eve"), text("whoami\r\nwevtutil cl Security\r\n(Get-Item evil.exe).CreationTime = '05/13/2014'\r\n"));
        return d;
    }

    public static int find(byte[] data, byte[] what) {
        for (int i = 0; i + what.length <= data.length; i++) {
            int k = 0;
            while (k < what.length && data[i + k] == what[k]) {
                k++;
            }
            if (k == what.length) {
                return i;
            }
        }
        return -1;
    }

    /** An ext4 test disk from the resources ("clean" or "attacked"). */
    public static Path linux(String which, Path target) throws IOException {
        try (InputStream in = new GZIPInputStream(Disks.class.getResourceAsStream("linux_" + which + ".img.gz"))) {
            Files.copy(in, target, StandardCopyOption.REPLACE_EXISTING);
        }
        return target;
    }
}
