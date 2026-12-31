package org.remnantix.detect;

import java.io.IOException;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.remnantix.core.BlindSpot;
import org.remnantix.core.ByteSource;
import org.remnantix.core.Finding;
import org.remnantix.core.Rule;
import org.remnantix.core.Text;
import org.remnantix.parse.Commands;
import org.remnantix.parse.Evtx;
import org.sleuthkit.datamodel.AbstractFile;
import org.sleuthkit.datamodel.TskCoreException;

/** Checks Windows event logs for removed, hidden and altered events, and for events that report tampering. */
public final class EventLogCheck {

    /** Logs whose events are decoded; every other log is still checked for structure and numbering. */
    private static final Set<String> DECODED = Set.of("security.evtx", "system.evtx", "application.evtx", "windows powershell.evtx",
            "microsoft-windows-powershell%4operational.evtx", "microsoft-windows-sysmon%4operational.evtx");
    private static final String[] MAIN = {"Security.evtx", "System.evtx", "Application.evtx"};
    /** Windows gets its final name within its first events; a later new name explains nothing. */
    private static final int SETUP_EVENTS = 3000;
    private static final Pattern HOST = Pattern.compile("HostApplication=(.*)");

    private record Command(String meaning, String text) {
    }

    private static final class Seen {
        long record;
        int event;
        double time;
        int times;
    }

    private record ClockStep(long object, String path, long event, double old, double now, String program) {
    }

    private record Cleared(String channel, String who, double confidence, String computer, long record, double time) {
    }

    private final Job job;
    /** Times at which Windows started or corrected its clock, from the System log of the same folder. */
    private double[] starts = new double[0];
    private final List<ClockStep> steps = new ArrayList<>();
    private int normalJumps;
    private AbstractFile file;
    private String path;
    private long events;

    private EventLogCheck(Job job) {
        this.job = job;
    }

    public static void run(Job job) throws TskCoreException {
        EventLogCheck check = new EventLogCheck(job);
        Map<String, List<AbstractFile>> folders = new LinkedHashMap<>();
        for (AbstractFile f : job.files("extension = 'evtx' AND " + Job.EXISTING + " AND meta_type <> 2")) {
            folders.computeIfAbsent(f.getFileSystemObjectId().orElse(0L) + f.getParentPath(), k -> new ArrayList<>()).add(f);
        }
        int logs = 0;
        for (List<AbstractFile> folder : folders.values()) {
            folder.sort((a, b) -> Boolean.compare(!a.getName().equalsIgnoreCase("System.evtx"), !b.getName().equalsIgnoreCase("System.evtx")));
            check.starts = new double[0];
            for (AbstractFile f : folder) {
                if (job.cancelled.getAsBoolean()) {
                    return;
                }
                logs++;
                try {
                    check.log(f);
                } catch (IOException e) {
                    job.missed("An event log could not be read: " + e.getMessage());
                }
            }
            check.clockSteps();
        }
        if (logs > 0) {
            job.checked.add(logs + " Windows event logs with " + check.events + " events");
        }
        if (check.normalJumps > 0) {
            job.notes.add("In " + check.normalJumps + " event logs the time goes back only where that is normal: at a system start, at a clock "
                    + "correction, after sleep, or while Windows was being installed.");
        }
        check.missing();
    }

    /** Each change of the clock is logged twice, but only the Security log names the program. */
    private void clockSteps() {
        for (ClockStep s : steps) {
            boolean setup = steps.stream().anyMatch(o -> Math.abs(o.old - s.old) < 60 && Math.abs(o.now - s.now) < 60
                    && o.program.toLowerCase(Locale.ROOT).endsWith("\\oobe\\msoobe.exe"));
            job.add(new Finding(Rule.EVTX_CLOCK_SET_BACK, s.object, s.path, setup ? 0.3 : 0.5, "Windows logged the clock moving back by "
                    + Text.duration(s.old - s.now) + ". " + (setup ? "The first start after installing Windows did this, when it asked for the date."
                    : "Fixing a wrong clock or starting another operating system can also cause this.")))
                    .at(s.now).with("Event", s.event).with("From", Text.date(s.old)).with("To", Text.date(s.now))
                    .with("Program", s.program.isEmpty() ? null : s.program);
        }
        steps.clear();
    }

    private void missing() throws TskCoreException {
        for (AbstractFile s : job.files("LOWER(parent_path) = '/windows/' AND LOWER(name) = 'system32' AND type = 0 AND dir_flags = 1")) {
            String fs = "fs_obj_id = " + s.getFileSystemObjectId().orElse(0L);
            if (!job.files(fs + " AND LOWER(parent_path) = '/windows/system32/config/' AND LOWER(name) = 'sysevent.evt'").isEmpty()) {
                job.missed("This Windows keeps its logs in the old .evt format, which Remnantix does not read.");
                continue;
            }
            List<String> present = job.files(fs + " AND LOWER(parent_path) = '" + NtfsCheck.LOGS + "' AND " + Job.EXISTING)
                    .stream().map(f -> f.getName().toLowerCase(Locale.ROOT)).toList();
            for (String name : MAIN) {
                if (!present.contains(name.toLowerCase(Locale.ROOT))) {
                    job.add(new Finding(Rule.EVTX_MISSING, s.getId(), "/Windows/System32/winevt/Logs/" + name, 0.7,
                            "Every Windows system has the log " + name + " and creates it again at start-up. It is missing here, so it was removed."));
                }
            }
        }
    }

    private Finding add(Rule rule, double confidence, String text) {
        return job.add(new Finding(rule, file.getId(), path, confidence, text));
    }

    private void log(AbstractFile f) throws IOException {
        file = f;
        path = Job.path(f);
        String name = f.getName().toLowerCase(Locale.ROOT);
        if (f.getSize() == 0) {
            return;
        }
        Content content = DECODED.contains(name) || name.startsWith("archive-security") ? new Content() : null;
        Evtx log = Evtx.read(ByteSource.of(f), job.cancelled, content == null ? null : content::event);
        if (log == null) {
            if (!onlyZeros(f)) {
                add(Rule.EVTX_HEADER_DESTROYED, 0.7, "The file no longer starts like an event log: it was overwritten or replaced.");
            }
            return;
        }
        events += log.entries.size();
        if (content != null) {
            if (name.equals("system.evtx")) {
                starts = content.starts.stream().mapToDouble(Double::doubleValue).sorted().toArray();
            }
            content.report();
        }
        structure(log, content == null ? 0 : content.namedFrom);
    }

    /** A file whose content was never written (a sparse or lost file) says nothing about tampering. */
    private static boolean onlyZeros(AbstractFile f) throws IOException {
        byte[] b = ByteSource.of(f).readAll(65536);
        return org.remnantix.core.Bytes.isZero(b, 0, b.length);
    }

    private boolean nearStart(double t) {
        int i = Arrays.binarySearch(starts, t - 3600);
        i = i < 0 ? -i - 1 : i;
        return i < starts.length && starts[i] <= t + 3600;
    }

    private void structure(Evtx log, long namedFrom) {
        List<Evtx.Entry> all = log.entries;
        String name = file.getName();
        // The newest block of a log that was open when the disk was copied is not finished; that is normal.
        int newest = all.isEmpty() ? -1 : all.get(all.size() - 1).chunk();
        List<Evtx.BadChunk> bad = log.bad.stream().filter(c -> !(log.dirty && c.chunk() == newest)).toList();
        if (!bad.isEmpty()) {
            add(Rule.EVTX_CHECKSUM, 0.85, bad.size() + " block(s) no longer match the checksum Windows stored with them: events were edited or "
                    + "overwritten outside the event log service.")
                    .with("First block", "at byte " + bad.get(0).offset() + ": " + bad.get(0).problem());
        }
        if (!log.hidden.isEmpty()) {
            Evtx.Hidden h = log.hidden.get(0);
            Finding f = add(Rule.EVTX_HIDDEN_RECORD, 0.95, log.hidden.size() + " complete event(s) lie inside the event before them, where Windows "
                    + "does not show them. Tools such as eventlogedit remove single events this way and repair the checksums.").at(h.time());
            for (Evtx.Hidden x : log.hidden.subList(0, Math.min(log.hidden.size(), 10))) {
                f.with("Hidden event " + x.id(), Text.date(x.time()) + ", inside event " + x.insideOf() + ", at byte " + x.offset());
            }
        }
        if (all.isEmpty()) {
            return;
        }
        renumbered(all);
        gaps(all, log, name);
        Evtx.Entry last = all.get(all.size() - 1);
        if (!log.dirty && log.bad.isEmpty() && log.nextRecord > last.id() + 1) {
            add(Rule.EVTX_TAIL_REMOVED, 0.65, "The log's header says the next event is number " + log.nextRecord + ", but the last one present is "
                    + last.id() + ". The newest events were removed.").at(last.time());
        }
        backwards(all, namedFrom);
    }

    /**
     * Each event stores its number twice. An exported copy is numbered again from 1, so the difference is the same
     * throughout; when the difference changes inside one log, events were taken out.
     */
    private void renumbered(List<Evtx.Entry> all) {
        Evtx.Entry before = null;
        Evtx.Entry first = null;
        Evtx.Entry[] place = new Evtx.Entry[2];
        int places = 0;
        for (Evtx.Entry e : all) {
            if (e.inside() < 0) {
                continue;
            }
            if (first == null) {
                first = e;
            }
            if (before != null && before.inside() - before.id() != e.inside() - e.id() && places++ == 0) {
                place[0] = before;
                place[1] = e;
            }
            before = e;
        }
        if (places == 0) {
            return;
        }
        boolean exported = first.inside() != first.id();
        long by = Math.abs(place[1].inside() - place[1].id() - place[0].inside() + place[0].id());
        add(Rule.EVTX_RENUMBERED, exported ? 0.5 : 0.9, "Every event stores its number twice. After event " + place[0].id()
                + " the two numbers drift apart by " + by + (exported
                ? ", in what looks like an exported copy: events are missing there, removed or left out by a filter."
                : ": events were taken out and the following ones renumbered to hide it."))
                .at(place[1].time()).with("Places", places).with("First place", "number " + place[1].id() + " outside, " + place[1].inside() + " inside")
                .blind(new BlindSpot(place[0].time(), place[1].time(), file.getName(), true));
    }

    private void gaps(List<Evtx.Entry> all, Evtx log, String name) {
        if (!log.bad.isEmpty()) {
            return;                                            // the missing events may be in the damaged block
        }
        int gaps = 0;
        for (int i = 1; i < all.size(); i++) {
            Evtx.Entry a = all.get(i - 1);
            Evtx.Entry b = all.get(i);
            if (b.id() > a.id() + 1 && gaps++ < Job.LEADS) {
                long missing = b.id() - a.id() - 1;
                add(Rule.EVTX_RECORD_GAP, 0.8, "Windows numbers events one after another. " + missing + " event(s) between number " + a.id() + " ("
                        + Text.date(a.time()) + ") and number " + b.id() + " (" + Text.date(b.time()) + ") are missing, so they were removed.")
                        .at(a.time()).with("Missing events", missing).blind(new BlindSpot(a.time(), b.time(), name, true));
            }
        }
    }

    /** @param namedFrom number of the first event with the PC's present name; Windows setup and manufacturers work before it */
    private void backwards(List<Evtx.Entry> all, long namedFrom) {
        int jumps = 0;
        int odd = 0;
        Evtx.Entry[] worst = new Evtx.Entry[2];
        boolean worstOdd = false;
        for (int i = 1; i < all.size(); i++) {
            Evtx.Entry a = all.get(i - 1);
            Evtx.Entry b = all.get(i);
            if (b.time() >= a.time() - 600) {
                continue;
            }
            jumps++;
            // On waking from sleep Windows writes a few events late, with the time before the sleep: the time
            // returns within a few events. After a real change of the clock it does not.
            boolean returns = false;
            for (int k = i + 1; k < Math.min(all.size(), i + 11); k++) {
                returns |= all.get(k).time() >= a.time() - 600;
            }
            boolean strange = !returns && !nearStart(b.time()) && b.id() >= namedFrom;
            odd += strange ? 1 : 0;
            if (worst[0] == null || strange && !worstOdd
                    || strange == worstOdd && a.time() - b.time() > worst[0].time() - worst[1].time()) {
                worst[0] = a;
                worst[1] = b;
                worstOdd = strange;
            }
        }
        normalJumps += jumps > 0 && odd == 0 ? 1 : 0;
        if (odd > 0) {
            add(Rule.EVTX_TIME_REVERSAL, 0.5, "Event " + worst[1].id() + " is " + Text.duration(worst[0].time() - worst[1].time())
                    + " older than event " + worst[0].id() + ", which was written before it: the clock was set back, or events were inserted.")
                    .at(worst[1].time()).with("Jumps", jumps).with("Unexplained jumps", odd)
                    .with("Before", Text.date(worst[0].time())).with("After", Text.date(worst[1].time()));
        }
    }

    // ---------------------------------------------------------------- content

    /** Collects what the events of one log say; reported when the whole log was read. */
    private final class Content {
        final List<Double> starts = new ArrayList<>();
        private final List<Cleared> cleared = new ArrayList<>();
        private final Map<Command, Seen> commands = new LinkedHashMap<>();
        private String computer = "";
        private long newest = -1;
        long namedFrom;

        void event(Evtx.Event e) {
            String pc = e.get("Computer");
            if (e.id > newest && !pc.isEmpty()) {
                newest = e.id;
                if (!pc.equalsIgnoreCase(computer)) {
                    namedFrom = computer.isEmpty() || e.id > SETUP_EVENTS ? 0 : e.id;
                }
                computer = pc;
            }
            int id = e.eventId();
            String provider = e.provider();
            boolean clock = provider.equals("Microsoft-Windows-Kernel-General");
            if (clock && (id == 1 || id == 12) || provider.equals("EventLog") && (id == 6005 || id == 6009 || id == 6013)) {
                starts.add(e.time);
            }
            if (provider.equals("Microsoft-Windows-Eventlog") && (id == 1102 || id == 104)) {
                cleared(e, id);
            } else if (id == 4719 && (e.get("AuditPolicyChanges").contains("8448") || e.get("AuditPolicyChanges").contains("8450"))) {
                boolean system = e.get("SubjectUserSid").equals("S-1-5-18");
                add(Rule.EVTX_AUDIT_DISABLED, system ? 0.35 : 0.7, who(e) + " switched off auditing for a category, so later actions of that kind "
                        + "were not logged." + (system ? " Windows itself does this when group policy is applied." : ""))
                        .at(e.time).with("Event", e.id).with("By", who(e)).with("Category", e.get("SubcategoryGuid"));
            } else if (id == 7040 && (e.get("param4").equals("EventLog") || e.get("Data4").equals("EventLog"))
                    && (e.get("param3") + e.get("Data3")).toLowerCase(Locale.ROOT).contains("disabled")) {
                add(Rule.EVTX_SERVICE_DISABLED, 0.85, "The service that writes all event logs was set to 'disabled'. Windows never does this itself.")
                        .at(e.time).with("Event", e.id);
            } else if (clock && id == 1 || id == 4616) {
                clock(e);
            }
            command(e, id, provider);
        }

        private void cleared(Evtx.Event e, int id) {
            String channel = id == 1102 ? "Security" : e.get("Channel").isEmpty() ? "unknown" : e.get("Channel");
            boolean main = List.of("Security", "System", "Application", "Windows PowerShell").contains(channel)
                    || channel.startsWith("Microsoft-Windows-PowerShell/") || channel.startsWith("Microsoft-Windows-Sysmon/");
            cleared.add(new Cleared(channel, who(e), id == 1102 ? 0.95 : main ? 0.9 : 0.35, e.get("Computer"), e.id, e.time));
        }

        private void clock(Evtx.Event e) {
            Double old = time(e.get(e.fields.containsKey("OldTime") ? "OldTime" : "PreviousTime"));
            Double now = time(e.get("NewTime"));
            String process = e.get("ProcessName");
            if (old != null && now != null && old - now > 600 && !process.toLowerCase(Locale.ROOT).endsWith("svchost.exe")) {
                steps.add(new ClockStep(file.getId(), path, e.id, old, now, process));
            }
        }

        private void command(Evtx.Event e, int id, String provider) {
            String text = "";
            if (id == 4688 || id == 1) {
                text = e.get("CommandLine");
            } else if (id == 4104 && e.get("ScriptBlockText").length() <= 2000) {
                text = e.get("ScriptBlockText");
            } else if (id == 400 && provider.equals("PowerShell")) {
                for (Map.Entry<String, String> f : e.fields.entrySet()) {
                    Matcher m = f.getKey().startsWith("Data") ? HOST.matcher(f.getValue()) : null;
                    if (m != null && m.find()) {
                        text = m.group(1);
                        break;
                    }
                }
            }
            if (text.isEmpty()) {
                return;
            }
            for (String meaning : Commands.onWindows(text)) {
                Command c = new Command(meaning, Text.cut(text.strip(), 500));
                Seen s = commands.get(c);
                if (s == null && commands.size() < Job.LIMIT) {
                    s = new Seen();
                    s.record = e.id;
                    s.event = id;
                    s.time = e.time;
                    commands.put(c, s);
                }
                if (s != null) {
                    s.times++;
                }
            }
        }

        void report() {
            Map<String, Integer> perChannel = new HashMap<>();
            for (Cleared c : cleared) {
                if (perChannel.merge(c.channel, 1, Integer::sum) > Job.LEADS) {
                    continue;
                }
                boolean renamed = !c.computer.isEmpty() && !c.computer.equalsIgnoreCase(computer);
                double confidence = renamed ? Math.min(c.confidence, 0.35) : c.confidence;
                Finding f = add(Rule.EVTX_LOG_CLEARED, confidence, "Windows records every clearing of a log. " + c.who + " cleared '" + c.channel
                        + "', which erased all of its earlier events." + (renamed ? " The PC had another name at that time: manufacturers and "
                        + "administrators clear the logs while they prepare a PC, before it gets its own name."
                        : confidence < 0.4 ? " This is a minor log that software also resets." : ""))
                        .title("Event log '" + c.channel + "' was cleared").at(c.time)
                        .with("Log", c.channel).with("Event", c.record).with("By", c.who).with("Computer", c.computer);
                if (confidence >= 0.4) {
                    f.blind(new BlindSpot(c.time - BlindSpot.BEFORE_CLEARING, c.time, c.channel + " event log", false));
                }
            }
            commands.forEach((c, s) -> add(Rule.EVTX_AF_COMMAND, 0.65, "Windows logged a command that " + c.meaning + ".")
                    .title("Command that " + c.meaning + " (event log)").at(s.time)
                    .with("Command", c.text).with("Times run", s.times).with("Event", s.record).with("Event ID", s.event));
        }
    }

    private static String who(Evtx.Event e) {
        String name = e.get("SubjectUserName");
        String domain = e.get("SubjectDomainName");
        return name.isEmpty() ? "An unknown user" : domain.isEmpty() ? name : domain + "\\" + name;
    }

    private static Double time(String text) {
        try {
            Instant i = Instant.parse(text);
            return i.getEpochSecond() + i.getNano() / 1e9;
        } catch (DateTimeParseException e) {
            return null;
        }
    }
}
