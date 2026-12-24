package org.remnantix.detect;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import org.remnantix.core.ByteSource;
import org.remnantix.core.Finding;
import org.remnantix.core.Rule;
import org.remnantix.core.Text;
import org.remnantix.parse.Commands;
import org.sleuthkit.datamodel.AbstractFile;
import org.sleuthkit.datamodel.BlackboardArtifact;
import org.sleuthkit.datamodel.BlackboardAttribute;
import org.sleuthkit.datamodel.DataArtifact;
import org.sleuthkit.datamodel.TskCoreException;

/** Looks for evidence-destroying commands and tools, in files and in the results Autopsy already extracted. */
public final class TraceCheck {

    private TraceCheck() {
    }

    public static void run(Job job) throws TskCoreException {
        powershell(job);
        prefetch(job);
        results(job);
    }

    private static void powershell(Job job) throws TskCoreException {
        List<AbstractFile> files = job.files("LOWER(parent_path) LIKE '%" + NtfsCheck.HISTORY + "' AND LOWER(name) LIKE '%_history.txt' AND meta_type = 1 AND "
                + Job.EXISTING);
        for (AbstractFile f : files) {
            String path = Job.path(f);
            if (f.getSize() == 0) {
                job.add(new Finding(Rule.PS_HISTORY_EMPTY, f.getId(), path, 0.5, "PowerShell creates this file when it saves the first command, so an "
                        + "empty file was emptied afterwards.").at(f.getMtime()));
                continue;
            }
            byte[] data;
            try {
                data = ByteSource.of(f).readAll(16 << 20);
            } catch (IOException e) {
                job.missed("A PowerShell history could not be read: " + e.getMessage());
                continue;
            }
            // One command per line; a backtick at the end continues it on the next line.
            StringBuilder command = new StringBuilder();
            int number = 0;
            int start = 1;
            int found = 0;
            for (String line : new String(data, StandardCharsets.UTF_8).split("\r?\n", -1)) {
                number++;
                if (command.length() == 0) {
                    start = number;
                }
                if (line.endsWith("`") && command.length() < 16384) {
                    command.append(line, 0, line.length() - 1).append('\n');
                    continue;
                }
                String text = command.append(line).toString();
                command.setLength(0);
                for (String meaning : Commands.onWindows(text)) {
                    if (found++ < Job.LIMIT) {
                        job.add(new Finding(Rule.PS_AF_COMMAND, f.getId(), path, 0.6, "The user typed a command that " + meaning + ".")
                                .title("Command that " + meaning + " (PowerShell history)").with("Line", start).with("Command", Text.cut(text.strip(), 500)));
                    }
                }
            }
        }
        if (!files.isEmpty()) {
            job.checked.add(files.size() + " PowerShell histories");
        }
    }

    private static void prefetch(Job job) throws TskCoreException {
        for (AbstractFile f : job.files("extension = 'pf' AND LOWER(parent_path) = '" + NtfsCheck.PREFETCH + "' AND " + Job.EXISTING)) {
            int cut = f.getName().lastIndexOf('-');
            if (cut > 0) {
                ran(job, f.getId(), Job.path(f), f.getName().substring(0, cut), f.getMtime(), "Windows creates a Prefetch file when a program runs");
            }
        }
    }

    private static void ran(Job job, long object, String path, String name, double time, String source) {
        double confidence = Commands.program(name);
        if (confidence > 0) {
            job.add(new Finding(Rule.TOOL_RUN, object, path, confidence, source + ", so " + name + " was used on this PC."
                    + (confidence < 0.4 ? " It is a common cleaning program, so on its own this is only a lead." : " It is made for destroying or "
                    + "falsifying evidence."))
                    .title("Evidence-destroying tool was run: " + name).at(time).with("Program", name));
        }
    }

    /** Programs, searches, downloads and installed software, as extracted by Autopsy's own modules. */
    private static void results(Job job) throws TskCoreException {
        int read = 0;
        Set<String> seen = new HashSet<>();
        for (BlackboardArtifact.Type type : List.of(BlackboardArtifact.Type.TSK_PROG_RUN, BlackboardArtifact.Type.TSK_INSTALLED_PROG,
                BlackboardArtifact.Type.TSK_WEB_SEARCH_QUERY, BlackboardArtifact.Type.TSK_WEB_DOWNLOAD)) {
            List<DataArtifact> all = job.db.getBlackboard().getDataArtifacts(type.getTypeID(), job.source);
            job.db.getBlackboard().loadBlackboardAttributes(all);
            read += all.size();
            for (DataArtifact a : all) {
                if (job.cancelled.getAsBoolean() || seen.size() >= Job.LIMIT) {
                    break;
                }
                String name = text(a, BlackboardAttribute.Type.TSK_PROG_NAME);
                double time = time(a);
                if (type.equals(BlackboardArtifact.Type.TSK_PROG_RUN)) {
                    // Prefetch files were read above; this adds what other traces, such as the registry, show.
                    if (seen.add("run " + name.toLowerCase(Locale.ROOT)) && job.findings.stream().noneMatch(f -> f.rule == Rule.TOOL_RUN
                            && name.equalsIgnoreCase(f.evidence.get("Program")))) {
                        ran(job, a.getId(), "Autopsy result 'Run Programs': " + name, name, time, "Autopsy found that this program was run");
                    }
                    continue;
                }
                String value = type.equals(BlackboardArtifact.Type.TSK_INSTALLED_PROG) ? name
                        : type.equals(BlackboardArtifact.Type.TSK_WEB_SEARCH_QUERY) ? text(a, BlackboardAttribute.Type.TSK_TEXT)
                        : text(a, BlackboardAttribute.Type.TSK_PATH) + " " + text(a, BlackboardAttribute.Type.TSK_URL);
                if (Commands.mentionsTool(value.replace('_', ' ').replace('+', ' ').replace('/', ' ').replace('\\', ' '))
                        && seen.add(type.getTypeName() + value.toLowerCase(Locale.ROOT))) {
                    job.add(new Finding(Rule.TOOL_TRACE, a.getId(), "Autopsy result '" + type.getDisplayName() + "'", 0.3,
                            "This result is about a tool or a method for destroying or falsifying evidence. On its own it is only a lead.")
                            .at(time).with(type.getDisplayName(), Text.cut(value.strip(), 500)));
                }
            }
        }
        if (read > 0) {
            job.checked.add(read + " programs, searches and downloads found by Autopsy");
        }
    }

    static String text(BlackboardArtifact a, BlackboardAttribute.Type type) throws TskCoreException {
        BlackboardAttribute v = a.getAttribute(type);
        return v == null || v.getValueString() == null ? "" : v.getValueString();
    }

    static double time(BlackboardArtifact a) throws TskCoreException {
        for (BlackboardAttribute v : a.getAttributes()) {
            if (v.getValueType() == BlackboardAttribute.TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.DATETIME && v.getValueLong() > 0) {
                return v.getValueLong();
            }
        }
        return 0;
    }
}
