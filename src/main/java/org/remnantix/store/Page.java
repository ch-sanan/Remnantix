package org.remnantix.store;

import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.remnantix.core.Text;
import org.remnantix.core.Trust;
import org.remnantix.detect.Activity;

/** The Evidence Trust report: one HTML file without links to anything outside. */
public final class Page {

    private static final int EXAMPLES = 40;
    private static final String STYLE = """
            body{font:15px/1.5 "Segoe UI",Arial,sans-serif;color:#1d2330;margin:0;background:#fff}
            main{max-width:1000px;margin:0 auto;padding:32px 24px 64px}
            h1{font-size:28px;margin:0 0 4px}h2{font-size:21px;margin:40px 0 8px;padding-top:16px;border-top:2px solid #1d2330}
            h3{font-size:16px;margin:28px 0 8px}p{margin:6px 0}.quiet{color:#5a6475}
            .verdict{border-left:8px solid;padding:12px 16px;margin:16px 0;background:#f5f6f8}
            .verdict b{font-size:19px}.bad{border-color:#b3261e}.warn{border-color:#b26a00}.fine{border-color:#2e7d32}.open{border-color:#5a6475}
            table{border-collapse:collapse;width:100%;margin:8px 0}th,td{text-align:left;vertical-align:top;padding:7px 10px;border-bottom:1px solid #d9dde4}
            th{font-size:13px;color:#5a6475}td{overflow-wrap:anywhere}td.n{white-space:nowrap}
            .finding{border:1px solid #d9dde4;border-radius:6px;padding:12px 16px;margin:10px 0;break-inside:avoid}
            .finding h4{margin:0 0 4px;font-size:16px}.tag{font-size:12px;font-weight:600;padding:2px 8px;border-radius:10px;color:#fff;margin-right:8px}
            .critical{background:#b3261e}.high{background:#b24a00}.medium{background:#8a6100}.lead{background:#5a6475}
            pre{font:13px/1.45 Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere;background:#f5f6f8;padding:8px 10px;margin:8px 0}
            """;

    private final StringBuilder out = new StringBuilder();

    public Page(String caseName, String when) {
        out.append("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\">")
                .append("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\"><title>Evidence Trust: ")
                .append(Text.html(caseName)).append("</title><style>").append(STYLE).append("</style></head><body><main><h1>Evidence Trust Report</h1><p class=\"quiet\">Case ")
                .append(Text.html(caseName)).append(". Written ").append(Text.html(when)).append(" by ").append(Store.MODULE).append(' ').append(Store.VERSION)
                .append(" for Autopsy. All times are UTC.</p>");
    }

    public void source(String name, Store.Summary s, List<Store.Saved> findings, List<Activity> activity) {
        out.append("<h2>").append(Text.html(name)).append("</h2>");
        if (s == null) {
            out.append("<p>Not checked yet. Run the ingest module Remnantix on this data source first.</p>");
            return;
        }
        out.append("<div class=\"verdict ").append(s.score() >= 50 ? "bad" : s.score() >= 20 ? "warn" : s.verdict().equals("No sign of tampering found") ? "fine" : "open").append("\"><b>").append(Text.html(s.verdict()))
                .append("</b><p>").append(s.scoreText()).append(s.score() < 0 ? ". This says nothing about whether the data was changed."
                : ". This is a measure of the signs found, not a probability.").append("</p></div>");
        periods(activity);
        List<Store.Saved> real = findings.stream().filter(f -> f.confidence() >= 100 * Trust.COUNTS).toList();
        List<Store.Saved> leads = findings.stream().filter(f -> f.confidence() < 100 * Trust.COUNTS).toList();
        if (!real.isEmpty()) {
            out.append("<h3>Findings (").append(real.size()).append(")</h3>");
            Map<String, List<Store.Saved>> groups = new LinkedHashMap<>();
            real.forEach(f -> groups.computeIfAbsent(f.technique() + " (" + f.mitre() + ")", k -> new java.util.ArrayList<>()).add(f));
            groups.forEach((k, list) -> {
                out.append("<h3>").append(Text.html(k)).append("</h3>");
                list.stream().limit(200).forEach(this::finding);
                if (list.size() > 200) {
                    out.append("<p>").append(list.size() - 200).append(" more are listed in Autopsy under Evidence Tampering.</p>");
                }
            });
        }
        if (!leads.isEmpty()) {
            out.append("<h3>Leads (").append(leads.size()).append(")</h3><p>These often have a normal cause and do not count towards the score.</p><table><tr><th>Lead</th>"
                    + "<th>Where</th><th>Time</th></tr>");
            leads.stream().limit(200).forEach(f -> out.append("<tr><td>").append(Text.html(f.title())).append("</td><td>").append(Text.html(f.path()))
                    .append("</td><td class=\"n\">").append(f.time() > 0 ? Text.date(f.time()) : "").append("</td></tr>"));
            out.append("</table>");
        }
        lines("What was checked", s.checked());
        lines("Notes and limits", s.notes());
    }

    private void finding(Store.Saved f) {
        String level = Trust.level(f.confidence() / 100.0);
        out.append("<div class=\"finding\"><h4><span class=\"tag ").append(level).append("\">").append(level).append(' ').append(f.confidence()).append("%</span>")
                .append(Text.html(f.title())).append("</h4><p class=\"quiet\">").append(Text.html(f.path()))
                .append(f.time() > 0 ? " &middot; " + Text.date(f.time()) : "").append("</p><p>").append(Text.html(f.text())).append("</p>");
        if (!f.evidence().isEmpty()) {
            out.append("<pre>").append(Text.html(f.evidence())).append("</pre>");
        }
        out.append("<p><b>How to check:</b> ").append(Text.html(f.howToCheck())).append("</p></div>");
    }

    private void periods(List<Activity> all) {
        if (all.isEmpty()) {
            return;
        }
        out.append("<h3>What happened while evidence was missing</h3><p>For these periods a log was erased or shortened. Other traces on the same disk still show what was "
                + "done.</p>");
        // The exact gaps first: what happened there is the strongest sign.
        for (Activity a : all.stream().sorted(Comparator.comparing(x -> !x.spot.removed())).toList()) {
            out.append("<div class=\"finding\"><h4>").append(Text.date(a.spot.from())).append(" to ").append(Text.date(a.spot.to())).append("</h4><p>")
                    .append(a.spot.removed() ? "Entries are missing from <b>" + Text.html(a.spot.source()) + "</b>."
                            : "The last 24 hours before <b>" + Text.html(a.spot.source()) + "</b> was erased. Everything older in it is gone too.")
                    .append("</p><p>").append(a.filesCreated).append(" files were created and ").append(a.filesModified).append(" last modified in this period.");
            if (a.items.isEmpty()) {
                out.append(" Autopsy has no other results for it.</p></div>");
                continue;
            }
            a.counts().forEach((type, n) -> out.append(' ').append(Text.html(type)).append(": ").append(n).append('.'));
            out.append("</p><table><tr><th>Time</th><th>Autopsy result</th><th>Content</th></tr>");
            int n = a.items.size();
            for (Activity.Item i : a.items.subList(Math.max(0, n - EXAMPLES), n)) {
                out.append("<tr><td class=\"n\">").append(Text.date(i.time())).append("</td><td>").append(Text.html(i.type())).append("</td><td>")
                        .append(Text.html(Text.cut(i.text(), 400))).append("</td></tr>");
            }
            out.append("</table>");
            if (n > EXAMPLES) {
                out.append("<p>The ").append(EXAMPLES).append(" newest of ").append(n).append(" are shown. All of them are in Autopsy.</p>");
            }
            out.append("</div>");
        }
    }

    private void lines(String title, String text) {
        if (!text.isBlank()) {
            out.append("<h3>").append(title).append("</h3><ul>");
            text.lines().forEach(l -> out.append("<li>").append(Text.html(l)).append("</li>"));
            out.append("</ul>");
        }
    }

    public String finish() {
        return out.append("<h2>How to read this report</h2><p>A finding is a contradiction between two records of the same event. It does not say who caused it. Confirm "
                + "important findings by hand with the step given under <b>How to check</b>. No finding does not prove that nothing was changed.</p></main></body></html>\n").toString();
    }
}
