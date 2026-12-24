package org.remnantix.testdata;

import static org.remnantix.testdata.Disks.EVENTLOG;
import static org.remnantix.testdata.Disks.HISTORY;
import static org.remnantix.testdata.Disks.LOGS;
import static org.remnantix.testdata.Disks.T;
import static org.remnantix.testdata.Disks.text;

import java.util.List;
import java.util.Random;

/** A healthy Windows disk with the disorder of real life; a different one for every number. */
public final class RandomDisk {

    private static final String KERNEL = "Microsoft-Windows-Kernel-General";
    private static final List<String> HARMLESS = List.of("Get-ChildItem -Recurse", "git commit -m 'remove old event log code'", "wevtutil el", "ipconfig /flushdns",
            "Remove-Item .\\build -Recurse", "(Get-Item .\\a.txt).LastWriteTime", "Get-WinEvent -LogName Security -MaxEvents 5", "notepad $PROFILE", "vssadmin list shadows");

    private RandomDisk() {
    }

    public static NtfsDisk clean(long seed) {
        Random r = new Random(seed);
        double start = T + 3000 + r.nextInt(5000);
        EvtxFile system = new EvtxFile();
        double t = start;
        for (int day = 0; day < 1 + r.nextInt(6); day++) {
            system.add(t, 12, KERNEL, "System", "StartTime", "x").add(t + 1, 6005, "EventLog", "System", "Data", "");
            for (int i = 0; i < 10 + r.nextInt(300); i++) {
                t += r.nextDouble() * 300;
                system.add(t, 7036, "Service Control Manager", "System", "param1", "service " + r.nextInt(50), "param2", r.nextBoolean() ? "running" : "stopped");
            }
            if (r.nextInt(3) == 0) {                           // the clock is corrected a little, or an event is written late after sleep
                system.add(t + 5, 1, KERNEL, "System", "NewTime", "2026-06-01T10:00:00.0000000Z", "OldTime", "2026-06-01T10:00:02.0000000Z");
            } else if (r.nextInt(3) == 0) {
                system.add(t + 40_000, 107, "Microsoft-Windows-Kernel-Power", "System", "a", "b").add(t + 10, 42, "Microsoft-Windows-Kernel-Power", "System", "a", "c")
                        .add(t + 40_002, 1, "Microsoft-Windows-Power-Troubleshooter", "System", "a", "d");
                t += 40_002;
            }
            if (r.nextInt(3) == 0) {
                system.add(t + 6, 7040, "Service Control Manager", "System", "param1", "Update", "param2", "auto start", "param3", "disabled", "param4", "wuauserv");
            }
            t += 30_000 + r.nextInt(50_000);
        }
        EvtxFile security = new EvtxFile();
        if (r.nextInt(3) == 0) {                               // cleared by the manufacturer, under another computer name
            security.computer("WIN-" + r.nextInt(9999)).add(T + 100, 1102, EVENTLOG, "Security", "SubjectUserName", "Administrator").computer("PC01");
        }
        security.routine("Security", 20 + r.nextInt(1500), start);
        EvtxFile application = new EvtxFile().routine("Application", 5 + r.nextInt(800), start);
        if (r.nextInt(2) == 0) {                               // copied while Windows was running
            system.dirty();
            security.dirty();
        }
        NtfsDisk d = new NtfsDisk(T);
        d.file(LOGS + "Security.evtx", security.build());
        d.file(LOGS + "System.evtx", system.build());
        d.file(LOGS + "Application.evtx", application.build());
        StringBuilder history = new StringBuilder();
        for (int i = 0; i < 1 + r.nextInt(30); i++) {
            history.append(HARMLESS.get(r.nextInt(HARMLESS.size()))).append("\r\n");
        }
        d.file(HISTORY, text(history.toString()));
        for (int i = 0; i < 3 + r.nextInt(40); i++) {
            d.file("/Windows/Prefetch/APP" + i + ".EXE-" + String.format("%08X", r.nextInt()) + ".pf", text("MAM"));
        }
        files(d, r);
        return d;
    }

    private static void files(NtfsDisk d, Random r) {
        double t = T + 10_000;
        for (int p = 0; p < 1 + r.nextInt(3); p++) {           // installers and unpacked archives restore old dates
            t += 5000;
            boolean zip = r.nextBoolean();
            for (int i = 0; i < 10 + r.nextInt(50); i++) {
                double old = zip ? 1_500_000_000 + r.nextInt(90_000_000) / 2 * 2 : 1_500_000_000 + r.nextDouble() * 1e7;
                double now = t + i / 40.0 + r.nextDouble() / 50;
                d.file("/Program Files/App" + p + "/part" + i + (zip ? ".txt" : ".dll"), new byte[r.nextInt(3000)], NtfsDisk.times(old, old, now, zip ? old : now),
                        NtfsDisk.times(now, now, now, now));
            }
        }
        for (int i = 0; i < 20 + r.nextInt(80); i++) {
            t += r.nextInt(4000) + r.nextDouble();
            String path = "/Users/bob/Documents/note" + i + (r.nextInt(4) == 0 ? ".tmp" : ".docx");
            int kind = r.nextInt(5);
            double old = 1_600_000_000 + r.nextDouble() * 1e7;
            NtfsDisk.Node n = d.file(path, new byte[r.nextInt(9000)], kind == 0 ? NtfsDisk.times(t, old, t + 1, t + 1)     // a copy keeps its modified date
                    : kind == 1 && r.nextInt(8) == 0 ? NtfsDisk.times(old, old, t, t)                                      // moved here from another disk
                    : NtfsDisk.times(t, t + 1, t + 1, t + 1), NtfsDisk.times(t, t, t, t));
            d.usn(n, NtfsDisk.CREATE, t);
            d.usn(n, NtfsDisk.CREATE | NtfsDisk.EXTEND, t + 1);
            if (kind == 0) {
                d.usn(n, NtfsDisk.CREATE | NtfsDisk.EXTEND | NtfsDisk.BASIC_INFO, t + 1);
                d.usn(n, NtfsDisk.CREATE | NtfsDisk.EXTEND | NtfsDisk.BASIC_INFO | NtfsDisk.CLOSE, t + 1);
            } else {
                d.usn(n, NtfsDisk.CREATE | NtfsDisk.EXTEND | NtfsDisk.CLOSE, t + 1.01);
            }
            if (r.nextInt(6) == 0) {                           // a program saves through a temporary file and deletes it
                d.usn(9000 + i, 1, d.find("/Users/bob/Documents"), "~WRD" + i + ".tmp", NtfsDisk.CREATE | NtfsDisk.CLOSE, t + 2, 2);
                d.usn(9000 + i, 1, d.find("/Users/bob/Documents"), "~WRD" + i + ".tmp", NtfsDisk.RENAME_OLD, t + 2.1, 2);
                d.usn(9000 + i, 1, d.find("/Users/bob/Documents"), "aa.tmp", NtfsDisk.RENAME_NEW | NtfsDisk.CLOSE, t + 2.2, 2);
                d.usn(9000 + i, 1, d.find("/Users/bob/Documents"), "aa.tmp", NtfsDisk.DELETE | NtfsDisk.CLOSE, t + 2.3, 2);
            }
        }
        for (int i = 0; i < r.nextInt(8); i++) {               // Windows removes some Prefetch files by itself
            d.usn(9500 + i, 1, d.find("/Windows/Prefetch"), "OLD" + i + ".EXE-11111111.pf", NtfsDisk.DELETE | NtfsDisk.CLOSE, t + 10 + i, 2);
        }
    }
}
