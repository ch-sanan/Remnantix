package org.remnantix.store;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.remnantix.testdata.Disks.ATTACK;
import static org.remnantix.testdata.Disks.GAP;
import static org.remnantix.testdata.Disks.T;
import static org.remnantix.testdata.Disks.text;

import java.util.List;
import org.junit.Test;
import org.remnantix.detect.Activity;
import org.remnantix.detect.Analysis;
import org.remnantix.detect.FileHistory;
import org.remnantix.detect.Job;
import org.remnantix.testdata.Disks;
import org.remnantix.testdata.NtfsDisk;
import org.remnantix.testdata.TestCase;
import org.sleuthkit.datamodel.AbstractFile;
import org.sleuthkit.datamodel.AnalysisResult;
import org.sleuthkit.datamodel.BlackboardArtifact;
import org.sleuthkit.datamodel.BlackboardAttribute;

/** Results in the case, the report and the tab. */
public class StoreTest {

    private static void visit(TestCase box, long source, String url, double time) throws Exception {
        box.db.getBlackboard().newDataArtifact(BlackboardArtifact.Type.TSK_WEB_HISTORY, source, source, List.of(
                new BlackboardAttribute(BlackboardAttribute.Type.TSK_URL, "test", url),
                new BlackboardAttribute(BlackboardAttribute.Type.TSK_DATETIME_ACCESSED, "test", (long) time)), null);
    }

    private static Store.Summary run(TestCase box, Store store, long source) throws Exception {
        Job job = box.check(source);
        assertTrue(job.notes.toString(), job.complete);
        return store.save(job, Analysis.activity(job), null);
    }

    private static int count(TestCase box, BlackboardArtifact.Type type, long source) throws Exception {
        return box.db.getBlackboard().getArtifacts(List.of(type), List.of(source)).size();
    }

    @Test
    public void resultsBlindPeriodsAndRepeatedRuns() throws Exception {
        try (TestCase box = new TestCase()) {
            long source = box.add(Disks.attacked());
            long clean = box.add(Disks.windows());
            visit(box, source, "https://inside.gap/", GAP + 200);
            visit(box, source, "https://before.clearing/", ATTACK - 300);
            visit(box, source, "https://long.before/", T - 200_000);
            visit(box, clean, "https://other.disk/", GAP + 200);
            Store store = new Store(box.db);
            assertNull("Nothing before the first run", store.summary(source));

            Store.Summary s = run(box, store, source);
            assertEquals(100, s.score());
            assertEquals(s, store.summary(source));
            List<Store.Saved> saved = store.findings(source);
            assertEquals(16, saved.size());
            Store.Saved used = saved.stream().filter(f -> f.rule().equals("BLIND-SPOT-ACTIVITY")).findFirst().orElseThrow();
            assertTrue(used.text(), used.text().contains("found 1 trace of use"));

            List<AnalysisResult> marks = box.db.getBlackboard().getAnalysisResultsByType(store.hidden.getTypeID(), source);
            assertEquals("Only the two visits in blind periods", 2, marks.size());
            List<String> why = marks.stream().map(AnalysisResult::getJustification).sorted().toList();
            assertTrue(why.get(0), why.get(0).startsWith("Entries of this time were removed from System.evtx. The "));
            assertTrue(why.get(1), why.get(1).startsWith("The ") && why.get(1).contains("Security event log was erased at ")
                    && why.get(1).contains("Windows PowerShell event log was erased at ") && !why.get(1).contains("System.evtx"));

            int events = count(box, BlackboardArtifact.Type.TSK_TL_EVENT, source);
            assertEquals(11, events);
            assertEquals("A second run replaces the results", s, run(box, store, source));
            assertEquals(16, store.findings(source).size());
            assertEquals(1, count(box, store.trust, source));
            AnalysisResult answer = box.db.getBlackboard().getAnalysisResultsByType(store.trust.getTypeID(), source).get(0);
            assertEquals("Tamper score 100 of 100, 15 finding(s) and 1 lead(s)", answer.getJustification());
            assertEquals(2, count(box, store.hidden, source));
            assertEquals("and does not repeat the timeline entries", events, count(box, BlackboardArtifact.Type.TSK_TL_EVENT, source));

            assertEquals("The other disk stays clean", 0, run(box, store, clean).score());
            assertEquals(0, store.findings(clean).size());
            assertEquals(16, store.findings(source).size());
            assertEquals("", new Store(box.db).summary(source).notes().replaceAll("(?m)^\\d+ files have a visible creation date.*$", "").strip());
        }
    }

    @Test
    public void nothingToCheckIsNotCalledClean() throws Exception {
        try (TestCase box = new TestCase()) {
            Store store = new Store(box.db);
            long empty = box.emptySource();
            Store.Summary s = run(box, store, empty);
            assertEquals(-1, s.score());
            assertTrue(s.verdict(), s.verdict().startsWith("Not checked"));
            assertEquals(s, store.summary(empty));
            Page page = new Page("Case", "now");
            page.source("empty", s, List.of(), List.of());
            String html = page.finish();
            assertTrue(html, html.contains("No tamper score") && html.contains("verdict open") && !html.contains("No sign of tampering"));

            Job job = box.check(box.add(Disks.windows()));
            assertTrue(job.complete);
            job.complete = false;
            assertEquals("No sign of tampering found, but not everything could be checked", store.save(job, List.of(), null).verdict());
        }
    }

    @Test
    public void savedFindingsComeBackComplete() throws Exception {
        try (TestCase box = new TestCase()) {
            long source = box.add(Disks.attacked());
            Job job = box.check(source);
            Store store = new Store(box.db);
            store.save(job, Analysis.activity(job), null);
            for (Store.Saved f : store.findings(source)) {
                var before = job.findings.stream().filter(x -> x.rule.id().equals(f.rule()) && x.title().equals(f.title()) && x.path.equals(f.path())
                        && x.details().equals(f.evidence())).findFirst().orElseThrow(() -> new AssertionError("not the same: " + f));
                assertEquals(before.explanation, f.text());
                assertEquals(before.time() == null ? 0 : Math.floor(before.time()), f.time(), 0);
                assertEquals(Math.round(before.confidence * 100), f.confidence());
                assertEquals(before.blindSpot() == null, f.blindSpot() == null);
                if (f.blindSpot() != null) {
                    assertEquals(before.blindSpot().source(), f.blindSpot().source());
                    assertEquals(before.blindSpot().removed(), f.blindSpot().removed());
                    assertEquals(before.blindSpot().from(), f.blindSpot().from(), 1);
                    assertEquals(before.blindSpot().to(), f.blindSpot().to(), 1);
                }
            }
        }
    }

    @Test
    public void hostileNamesCannotChangeTheReport() throws Exception {
        try (TestCase box = new TestCase()) {
            String evil = "<img src=x onerror=alert(1)>&\u202Efdp.exe";
            NtfsDisk d = Disks.windows();
            d.file("/Windows/Temp/" + evil, text("MZ"), NtfsDisk.times(1.4e9, 1.4e9, T + 29_060, 1.4e9), NtfsDisk.times(T + 29_000, T + 29_000, T + 29_000, T + 29_000));
            long source = box.add(d);
            Store store = new Store(box.db);
            Store.Summary s = run(box, store, source);
            visit(box, source, "https://x.example/<script>alert(2)</script>", GAP);
            List<Store.Saved> findings = store.findings(source);
            assertEquals(1, findings.size());
            Page page = new Page("Case <b>1</b>", "2027-01-01");
            page.source("disk\"><script>.img", s, findings, List.of());
            AbstractFile file = box.db.getAbstractFileById(findings.get(0).result().getObjectID());
            FileHistory h = FileHistory.of(box.db, file);
            for (String html : List.of(page.finish(), FileCard.html(file.getUniquePath(), true, store.findingsOf(file.getId()), h, h.events(() -> false)),
                    FileCard.message("<script>"))) {
                assertFalse(html, html.contains("<img") || html.contains("<script") || html.contains("\u202E") || html.contains("<b>1</b>"));
            }
        }
    }

    @Test
    public void reportShowsWhatHappenedInTheBlindPeriod() throws Exception {
        try (TestCase box = new TestCase()) {
            long source = box.add(Disks.attacked());
            visit(box, source, "https://inside.gap/", GAP + 200);
            Store store = new Store(box.db);
            Store.Summary s = run(box, store, source);
            List<Store.Saved> findings = store.findings(source);
            List<Activity> activity = Activity.find(box.db, source, findings.stream().map(Store.Saved::blindSpot).filter(b -> b != null).toList());
            assertEquals("Two cleared logs and one gap", 3, activity.size());
            Page page = new Page("Case", "now");
            page.source("disk.img", s, findings, activity);
            page.source("other.img", null, List.of(), List.of());
            String html = page.finish();
            for (String part : List.of("Tampered: strong signs", "Tamper score 100 of 100", "https://inside.gap/", "Entries are missing from <b>System.evtx</b>",
                    "/Users/bob/plan.xlsx", "T1070.001", "Leads (1)", "Not checked yet")) {
                assertTrue(part, html.contains(part));
            }
            assertTrue("The exact gap comes first", html.indexOf("Entries are missing from") < html.indexOf("The last 24 hours before"));
            assertFalse("Nothing is loaded from outside", html.contains("href") || html.contains("src=") || html.contains("url("));
        }
    }

    @Test
    public void tabShowsBothSetsOfDatesAndTheJournal() throws Exception {
        try (TestCase box = new TestCase()) {
            long source = box.add(Disks.attacked());
            Store store = new Store(box.db);
            run(box, store, source);
            AbstractFile file = box.db.findAllFilesWhere("name = 'evil.exe'").get(0);
            FileHistory h = FileHistory.of(box.db, file);
            List<FileHistory.Event> events = h.events(() -> false);
            assertEquals(List.of("created", "content added", "dates or properties changed"), events.stream().map(FileHistory.Event::action).toList());
            String html = FileCard.html(file.getUniquePath(), true, store.findingsOf(file.getId()), h, events);
            for (String part : List.of("Do not rely on this file", "2014-05-13 16:53:20.0000000 UTC", "older than the kernel", "contradicts the creation date",
                    "contradicts the modified date")) {
                assertTrue(part, html.contains(part));
            }
            AbstractFile normal = box.db.findAllFilesWhere("name = 'doc1.txt'").get(0);
            FileHistory n = FileHistory.of(box.db, normal);
            assertTrue(FileCard.html("/x", true, List.of(), n, n.events(() -> false)).contains("No sign of tampering found for this file"));
            assertEquals(List.of(), store.findingsOf(normal.getId()));
            assertTrue(FileCard.html("/x", false, List.of(), n, List.of()).contains("This disk was not checked yet"));
            assertTrue(FileCard.html("/x", true, List.of(), null, List.of()).contains("No finding for this file"));
        }
    }
}
