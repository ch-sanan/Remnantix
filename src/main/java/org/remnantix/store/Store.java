package org.remnantix.store;

import java.util.ArrayList;
import java.util.List;
import org.remnantix.core.BlindSpot;
import org.remnantix.core.Finding;
import org.remnantix.core.Rule;
import org.remnantix.core.Text;
import org.remnantix.core.Trust;
import org.remnantix.detect.Activity;
import org.remnantix.detect.Job;
import org.sleuthkit.datamodel.AnalysisResult;
import org.sleuthkit.datamodel.Blackboard;
import org.sleuthkit.datamodel.Blackboard.BlackboardException;
import org.sleuthkit.datamodel.BlackboardArtifact;
import org.sleuthkit.datamodel.BlackboardAttribute;
import org.sleuthkit.datamodel.BlackboardAttribute.TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE;
import org.sleuthkit.datamodel.DataArtifact;
import org.sleuthkit.datamodel.Score;
import org.sleuthkit.datamodel.SleuthkitCase;
import org.sleuthkit.datamodel.TimelineEventType;
import org.sleuthkit.datamodel.TskCoreException;

/** Keeps the results in the Autopsy case, where they appear in the tree, the timeline and every report. */
public final class Store {

    public static final String MODULE = "Remnantix";
    public static final String VERSION = "3.2.0";
    /** Autopsy results marked per blind period, and altogether. */
    private static final int MARKS_PER_PERIOD = 200;
    private static final int MARKS = 2000;

    /** The answer for one data source; the score is -1 when there was nothing to check. */
    public record Summary(int score, String verdict, String checked, String notes) {
        public String scoreText() {
            return score < 0 ? "No tamper score" : "Tamper score " + score + " of 100";
        }
    }

    /** A finding as it is stored in the case. */
    public record Saved(AnalysisResult result, String rule, String title, String text, String technique, String mitre, int confidence, double time, String path,
            String evidence, String howToCheck, BlindSpot blindSpot) {
    }

    private final SleuthkitCase db;
    private final Blackboard board;
    public final BlackboardArtifact.Type tampering;
    public final BlackboardArtifact.Type trust;
    public final BlackboardArtifact.Type hidden;
    private final BlackboardAttribute.Type rule;
    private final BlackboardAttribute.Type confidence;
    private final BlackboardAttribute.Type when;
    private final BlackboardAttribute.Type technique;
    private final BlackboardAttribute.Type mitre;
    private final BlackboardAttribute.Type check;
    private final BlackboardAttribute.Type score;
    private final BlackboardAttribute.Type checked;
    private final BlackboardAttribute.Type notes;
    private final BlackboardAttribute.Type blindFrom;
    private final BlackboardAttribute.Type blindTo;
    private final BlackboardAttribute.Type blindSource;
    private final BlackboardAttribute.Type blindKind;

    public Store(SleuthkitCase db) throws TskCoreException {
        this.db = db;
        this.board = db.getBlackboard();
        try {
            tampering = board.getOrAddArtifactType("REMNANTIX_TAMPERING", "Evidence Tampering", BlackboardArtifact.Category.ANALYSIS_RESULT);
            trust = board.getOrAddArtifactType("REMNANTIX_EVIDENCE_TRUST", "Evidence Trust", BlackboardArtifact.Category.ANALYSIS_RESULT);
            hidden = board.getOrAddArtifactType("REMNANTIX_BLIND_ACTIVITY", "Activity While Evidence Was Missing", BlackboardArtifact.Category.ANALYSIS_RESULT);
            rule = type("RULE", TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.STRING, "Rule");
            confidence = type("CONFIDENCE", TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.INTEGER, "Confidence (%)");
            // Dates are kept as text: Autopsy turns every real date into a timeline event that only shows a number.
            when = type("WHEN", TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.STRING, "When");
            technique = type("TECHNIQUE", TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.STRING, "Technique");
            mitre = type("MITRE", TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.STRING, "MITRE ATT&CK");
            check = type("CHECK", TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.STRING, "How to check");
            score = type("SCORE", TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.INTEGER, "Tamper score (0-100)");
            checked = type("CHECKED", TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.STRING, "Checked");
            notes = type("NOTES", TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.STRING, "Notes and limits");
            blindFrom = type("BLIND_FROM", TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.STRING, "Evidence missing from");
            blindTo = type("BLIND_TO", TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.STRING, "Evidence missing until");
            blindSource = type("BLIND_SOURCE", TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.STRING, "Silent evidence");
            blindKind = type("BLIND_KIND", TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.STRING, "Missing part");
        } catch (BlackboardException e) {
            throw new TskCoreException("Remnantix result types could not be created", e);
        }
    }

    private BlackboardAttribute.Type type(String name, TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE value, String label) throws BlackboardException {
        return board.getOrAddAttributeType("REMNANTIX_" + name, value, label);
    }

    // ---------------------------------------------------------------- writing

    /** Replaces the results of an earlier run on the same data source. */
    public Summary save(Job job, List<Activity> activity, Long ingestJob) throws TskCoreException {
        Trust t = new Trust();
        job.findings.forEach(f -> t.add(f.rule.technique, f.confidence));
        boolean examined = !job.checked.isEmpty() || !job.findings.isEmpty();
        String verdict = t.verdict(examined, job.complete);
        String what = job.checked.isEmpty() ? "Nothing in this data source could be checked." : String.join("\n", job.checked);
        List<BlackboardArtifact> created = new ArrayList<>();
        List<AnalysisResult> earlier = new ArrayList<>();      // read before the change begins, so that the case is not locked against itself
        for (BlackboardArtifact.Type old : List.of(tampering, trust, hidden)) {
            earlier.addAll(board.getAnalysisResultsByType(old.getTypeID(), job.source));
        }
        java.util.Set<String> shown = shown(job);
        SleuthkitCase.CaseDbTransaction change = db.beginTransaction();
        try {
            for (AnalysisResult r : earlier) {
                board.deleteAnalysisResult(r.getId(), change);
            }
            for (Finding f : job.findings) {
                created.add(add(tampering, f.objectId, job.source, f.confidence >= 0.85 ? Score.SCORE_NOTABLE
                        : f.confidence >= Trust.COUNTS ? Score.SCORE_LIKELY_NOTABLE : Score.SCORE_UNKNOWN, f.title(), f.explanation, attributes(f), change));
            }
            mark(job, activity, created, change);
            timeline(job, ingestJob, shown, created, change);
            List<BlackboardAttribute> a = new ArrayList<>();
            if (examined) {
                a.add(new BlackboardAttribute(score, MODULE, t.tamperScore()));
            }
            a.add(new BlackboardAttribute(checked, MODULE, listed(what)));
            a.add(new BlackboardAttribute(notes, MODULE, String.join("\n", job.notes)));
            long counted = job.findings.stream().filter(f -> f.confidence >= Trust.COUNTS).count();
            created.add(add(trust, job.source, job.source, Score.SCORE_UNKNOWN, verdict, !examined ? what : "Tamper score " + t.tamperScore() + " of 100, "
                    + counted + " finding(s) and " + (job.findings.size() - counted) + " lead(s)", a, change));
            change.commit();
        } catch (TskCoreException | BlackboardException | RuntimeException e) {
            change.rollback();
            throw new TskCoreException("the results could not be saved: " + e.getMessage(), e);
        }
        try {
            board.postArtifacts(created, MODULE, ingestJob);
        } catch (BlackboardException e) {
            throw new TskCoreException("the results were saved but not announced to Autopsy", e);
        }
        return new Summary(examined ? t.tamperScore() : -1, verdict, what, String.join("\n", job.notes));
    }

    private AnalysisResult add(BlackboardArtifact.Type type, long object, long source, Score score, String conclusion, String justification,
            List<BlackboardAttribute> attributes, SleuthkitCase.CaseDbTransaction change) throws BlackboardException {
        return board.newAnalysisResult(type, object, source, score, Text.visible(conclusion), MODULE + " " + VERSION, Text.visible(justification), attributes, change)
                .getAnalysisResult();
    }

    private List<BlackboardAttribute> attributes(Finding f) {
        List<BlackboardAttribute> a = new ArrayList<>();
        a.add(new BlackboardAttribute(confidence, MODULE, (int) Math.round(100 * f.confidence)));
        a.add(new BlackboardAttribute(BlackboardAttribute.Type.TSK_PATH, MODULE, Text.visible(f.path)));
        if (f.time() != null) {
            a.add(new BlackboardAttribute(when, MODULE, Text.date(f.time())));
        }
        a.add(new BlackboardAttribute(BlackboardAttribute.Type.TSK_COMMENT, MODULE, listed(Text.visible(f.details()))));
        a.add(new BlackboardAttribute(check, MODULE, f.rule.howToCheck));
        a.add(new BlackboardAttribute(technique, MODULE, f.rule.technique.label));
        a.add(new BlackboardAttribute(mitre, MODULE, f.rule.technique.mitre));
        a.add(new BlackboardAttribute(rule, MODULE, f.rule.id()));
        BlindSpot b = f.blindSpot();
        if (b != null) {
            a.add(new BlackboardAttribute(blindFrom, MODULE, Text.date(b.from())));
            a.add(new BlackboardAttribute(blindTo, MODULE, Text.date(Math.ceil(b.to()))));
            a.add(new BlackboardAttribute(blindSource, MODULE, Text.visible(b.source())));
            a.add(new BlackboardAttribute(blindKind, MODULE, b.removed() ? "single entries" : "everything before the end"));
        }
        return a;
    }

    /** Marks the results of other Autopsy modules that fall into a blind period. */
    private void mark(Job job, List<Activity> activity, List<BlackboardArtifact> created, SleuthkitCase.CaseDbTransaction change) throws BlackboardException {
        java.util.Set<Long> marked = new java.util.HashSet<>();
        for (boolean removed : new boolean[]{true, false}) {                                   // the exact periods first
            for (Activity a : activity) {
                int n = a.spot.removed() == removed ? a.items.size() : 0;
                for (Activity.Item i : a.items.subList(Math.max(0, n - MARKS_PER_PERIOD), n)) { // the ones nearest to the clean-up
                    if (marked.size() < MARKS && marked.add(i.artifact().getId())) {
                        created.add(add(hidden, i.artifact().getId(), job.source, removed ? Score.SCORE_LIKELY_NOTABLE : Score.SCORE_UNKNOWN,
                                "Happened while evidence was missing", silent(activity, i.time()), List.of(new BlackboardAttribute(
                                BlackboardAttribute.Type.TSK_COMMENT, MODULE, Text.visible(i.type() + ", " + Text.date(i.time()) + ": " + i.text()))), change));
                    }
                }
            }
        }
        if (marked.size() >= MARKS) {
            job.notes.add("Only the first " + MARKS + " results in blind periods were marked; the report counts all of them.");
        }
    }

    /** Which evidence is silent about a moment, and why. */
    private static String silent(List<Activity> activity, double time) {
        java.util.Set<String> out = new java.util.LinkedHashSet<>();
        for (boolean removed : new boolean[]{true, false}) {
            for (Activity a : activity) {
                if (a.spot.removed() == removed && a.spot.contains(time)) {
                    out.add(removed ? "Entries of this time were removed from " + a.spot.source() + "."
                            : "The " + a.spot.source() + " was erased at " + Text.date(a.spot.to()) + ", less than 24 hours later.");
                }
            }
        }
        return String.join(" ", out);
    }

    /** What earlier runs added to the timeline. */
    private java.util.Set<String> shown(Job job) throws TskCoreException {
        java.util.Set<String> known = new java.util.HashSet<>();
        List<DataArtifact> old = board.getDataArtifacts(BlackboardArtifact.Type.TSK_TL_EVENT.getTypeID(), job.source);
        board.loadBlackboardAttributes(old);
        for (DataArtifact a : old) {
            BlackboardAttribute time = a.getAttribute(BlackboardAttribute.Type.TSK_DATETIME);
            known.add((time == null ? 0 : time.getValueLong()) + text(a, BlackboardAttribute.Type.TSK_DESCRIPTION));
        }
        return known;
    }

    /** Adds the real times to Autopsy's timeline. Data artifacts cannot be deleted, so an earlier run is not repeated. */
    private void timeline(Job job, Long ingestJob, java.util.Set<String> known, List<BlackboardArtifact> created, SleuthkitCase.CaseDbTransaction change) throws TskCoreException {
        BlackboardArtifact.Type type = BlackboardArtifact.Type.TSK_TL_EVENT;
        for (Finding f : job.findings) {
            if (f.time() == null || f.confidence < Trust.COUNTS) {
                continue;
            }
            long time = (long) Math.floor(f.time());
            String text = switch (f.rule) {
                case NTFS_CREATED_BACKDATED, NTFS_CHANGED_BEFORE_BIRTH -> "Real creation of " + f.path + " (its visible dates are older)";
                case USN_TIMESTAMP_REWOUND -> "The dates of " + f.path + " were changed";
                default -> f.title() + ": " + f.path;
            };
            text = MODULE + ": " + Text.visible(text);
            if (known.add(time + text)) {
                created.add(board.newDataArtifact(type, f.objectId, job.source, List.of(
                        new BlackboardAttribute(BlackboardAttribute.Type.TSK_TL_EVENT_TYPE, MODULE, TimelineEventType.LOG_ENTRY.getTypeID()),
                        new BlackboardAttribute(BlackboardAttribute.Type.TSK_DATETIME, MODULE, time),
                        new BlackboardAttribute(BlackboardAttribute.Type.TSK_DESCRIPTION, MODULE, text)), null, change));
            }
        }
    }

    // ---------------------------------------------------------------- reading

    /** Null when the data source was not checked yet. */
    public Summary summary(long source) throws TskCoreException {
        List<AnalysisResult> all = board.getAnalysisResultsByType(trust.getTypeID(), source);
        if (all.isEmpty()) {
            return null;
        }
        AnalysisResult r = all.get(all.size() - 1);
        return new Summary(r.getAttribute(score) == null ? -1 : number(r, score), r.getConclusion(), lines(text(r, checked)), text(r, notes));
    }

    public List<Saved> findings(long source) throws TskCoreException {
        List<AnalysisResult> all = board.getAnalysisResultsByType(tampering.getTypeID(), source);
        board.loadBlackboardAttributes(all);
        return saved(all);
    }

    public List<Saved> findingsOf(long object) throws TskCoreException {
        return saved(board.getAnalysisResults(object, tampering.getTypeID()));
    }

    private List<Saved> saved(List<AnalysisResult> all) throws TskCoreException {
        List<Saved> out = new ArrayList<>();
        for (AnalysisResult r : all) {
            String source = text(r, blindSource);
            BlindSpot b = source.isEmpty() ? null : new BlindSpot(Text.seconds(text(r, blindFrom)), Text.seconds(text(r, blindTo)), source, text(r, blindKind).equals("single entries"));
            out.add(new Saved(r, text(r, rule), r.getConclusion(), r.getJustification(), text(r, technique), text(r, mitre), number(r, confidence),
                    Text.seconds(text(r, when)), text(r, BlackboardAttribute.Type.TSK_PATH), lines(text(r, BlackboardAttribute.Type.TSK_COMMENT)),
                    text(r, check), b));
        }
        out.sort(java.util.Comparator.comparingInt(Saved::confidence).reversed().thenComparingDouble(Saved::time));
        return out;
    }

    private static String text(BlackboardArtifact a, BlackboardAttribute.Type type) throws TskCoreException {
        BlackboardAttribute v = a.getAttribute(type);
        return v == null || v.getValueString() == null ? "" : v.getValueString();
    }

    /** Autopsy shows several lines as one, so each line needs an end that can be seen. */
    private static String listed(String lines) {
        return lines.replace("\n", ";\n");
    }

    private static String lines(String listed) {
        return listed.replace(";\n", "\n");
    }

    private static int number(BlackboardArtifact a, BlackboardAttribute.Type type) throws TskCoreException {
        BlackboardAttribute v = a.getAttribute(type);
        return v == null ? 0 : v.getValueInt();
    }

    /** The technique a stored finding belongs to, for findings written by another version too. */
    public static Rule rule(Saved s) {
        return Rule.of(s.rule);
    }
}
