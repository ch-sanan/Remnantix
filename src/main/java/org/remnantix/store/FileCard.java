package org.remnantix.store;

import java.util.List;
import org.remnantix.core.Bytes;
import org.remnantix.core.Text;
import org.remnantix.core.Trust;
import org.remnantix.detect.FileHistory;

/** The content of the "Evidence Trust" tab, in the simple HTML that Swing can show. */
public final class FileCard {

    private static final String[] DATES = {"Created", "Modified", "Changed (MFT)", "Accessed"};

    /** Rules for the tab, within the few that Swing knows. */
    public static final List<String> STYLE = List.of("body{font-family:Segoe UI,Arial,sans-serif;font-size:11pt;margin:8px;color:#1d2330;background:#ffffff}",
            "h2{font-size:15pt;font-weight:bold;margin-top:4px;margin-bottom:2px}", "h3{font-size:12pt;font-weight:bold;margin-top:14px;margin-bottom:2px}",
            "p{margin-top:3px;margin-bottom:3px}", "b{font-weight:bold}", "th{font-weight:bold;text-align:left}", "td{text-align:left}");

    private FileCard() {
    }

    /**
     * @param checked whether Remnantix already ran on the file's data source
     * @param events  null while the change journal is still being read
     */
    public static String html(String path, boolean checked, List<Store.Saved> findings, FileHistory history, List<FileHistory.Event> events) {
        StringBuilder b = new StringBuilder("<html><body><h2>");
        int worst = findings.stream().mapToInt(Store.Saved::confidence).max().orElse(0);
        b.append(worst >= 100 * Trust.COUNTS ? "<font color=\"#b3261e\">Do not rely on this file without checking</font>"
                : worst > 0 ? "<font color=\"#8a6100\">Leads only, often with a normal cause</font>" : !checked ? "This disk was not checked yet"
                : history == null || history.times == null ? "No finding for this file" : "No sign of tampering found for this file")
                .append("</h2><p>").append(Text.html(path)).append(checked ? "</p>"
                : "</p><p>Run the ingest module Remnantix on this data source first. Only the file's own dates are shown here.</p>");
        for (Store.Saved f : findings) {
            b.append("<h3>").append(Text.html(f.title())).append(" (").append(f.confidence()).append("%)</h3><p>").append(Text.html(f.text())).append("</p>");
            if (!f.evidence().isEmpty()) {
                b.append("<p>").append(Text.html(f.evidence()).replace("\n", "<br>")).append("</p>");
            }
            b.append("<p><b>How to check:</b> ").append(Text.html(f.howToCheck())).append("</p>");
        }
        if (history == null || history.times == null) {
            return b.append("<p>This file has no NTFS record, so there is no second set of dates to compare.</p></body></html>").toString();
        }
        long[] visible = history.times.visible();
        long[] kernel = history.times.kernel();
        b.append("<h3>Two sets of dates</h3><table border=\"1\" cellspacing=\"0\" cellpadding=\"4\"><tr><th></th><th>Visible (any program can change it)</th>"
                + "<th>Kernel ($FILE_NAME)</th></tr>");
        for (int i = 0; i < 4; i++) {
            boolean older = i == 0 && visible != null && kernel != null && kernel[0] - visible[0] > 2 * Bytes.TICKS;
            b.append("<tr><td>").append(DATES[i]).append("</td><td>").append(older ? "<font color=\"#b3261e\">" : "")
                    .append(visible == null ? "missing" : Text.exact(visible[i])).append(older ? " (older than the kernel's)</font>" : "").append("</td><td>")
                    .append(kernel == null ? "missing" : Text.exact(kernel[i])).append("</td></tr>");
        }
        b.append("</table><p>An older visible creation date is normal for installed, unpacked and moved files.</p><h3>Change journal</h3>");
        if (!history.hasJournal()) {
            b.append("<p>This volume has no change journal.</p>");
        } else if (events == null) {
            b.append("<p>Reading...</p>");
        } else if (events.isEmpty()) {
            b.append("<p>The journal has no entry for this file. It only reaches back some days or weeks.</p>");
        } else {
            b.append("<table border=\"1\" cellspacing=\"0\" cellpadding=\"4\"><tr><th>Time</th><th>What happened</th><th>Name</th></tr>");
            events.forEach(e -> b.append("<tr><td>").append(Text.exact(e.ticks())).append("</td><td>").append(Text.html(e.action())).append("</td><td>")
                    .append(Text.html(e.name())).append("</td></tr>"));
            b.append("</table>");
        }
        return b.append("</body></html>").toString();
    }

    public static String message(String text) {
        return "<html><body><p>" + Text.html(text) + "</p></body></html>";
    }
}
