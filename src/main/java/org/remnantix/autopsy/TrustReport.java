package org.remnantix.autopsy;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.logging.Level;
import org.remnantix.core.Text;
import org.remnantix.detect.Activity;
import org.remnantix.store.Page;
import org.remnantix.store.Store;
import org.sleuthkit.autopsy.casemodule.Case;
import org.sleuthkit.autopsy.casemodule.NoCurrentCaseException;
import org.sleuthkit.autopsy.coreutils.Logger;
import org.sleuthkit.autopsy.report.GeneralReportModule;
import org.sleuthkit.autopsy.report.GeneralReportSettings;
import org.sleuthkit.autopsy.report.ReportProgressPanel;
import org.sleuthkit.datamodel.Content;
import org.sleuthkit.datamodel.TskCoreException;

/**
 * Adds "Evidence Trust" to Generate Report. The blind periods are compared with Autopsy's results again here, when
 * all other modules have finished.
 */
public final class TrustReport implements GeneralReportModule {

    private static final Logger LOG = Logger.getLogger(TrustReport.class.getName());

    @Override
    public String getName() {
        return "Evidence Trust (Remnantix)";
    }

    @Override
    public String getDescription() {
        return "Shows whether the evidence was tampered with, and what happened while evidence was missing.";
    }

    @Override
    public String getRelativeFilePath() {
        return "Evidence_Trust.html";
    }

    @Override
    public boolean supportsDataSourceSelection() {
        return true;
    }

    @Override
    public void generateReport(GeneralReportSettings settings, ReportProgressPanel progress) {
        progress.setIndeterminate(true);
        progress.start();
        try {
            Case current = Case.getCurrentCaseThrows();
            Path file = Path.of(settings.getReportDirectoryPath()).resolve(getRelativeFilePath());
            Store store = new Store(current.getSleuthkitCase());
            Page page = new Page(current.getDisplayName(), Text.date(System.currentTimeMillis() / 1000.0));
            List<Long> selected = settings.getSelectedDataSources();
            for (Content source : current.getDataSources()) {
                if (progress.getStatus() == ReportProgressPanel.ReportStatus.CANCELED) {
                    return;
                }
                if (selected != null && !selected.contains(source.getId())) {
                    continue;
                }
                progress.updateStatusLabel("Reading the results of " + source.getName());
                List<Store.Saved> findings = store.findings(source.getId());
                List<Activity> activity = Activity.find(current.getSleuthkitCase(), source.getId(),
                        findings.stream().map(Store.Saved::blindSpot).filter(b -> b != null).toList());
                page.source(source.getName(), store.summary(source.getId()), findings, activity);
            }
            Files.createDirectories(file.getParent());
            Files.writeString(file, page.finish(), StandardCharsets.UTF_8);
            current.addReport(file.toString(), Store.MODULE, "Evidence Trust");
            progress.complete(ReportProgressPanel.ReportStatus.COMPLETE);
        } catch (NoCurrentCaseException | TskCoreException | IOException | RuntimeException e) {
            LOG.log(Level.SEVERE, "The Evidence Trust report could not be written", e);
            progress.complete(ReportProgressPanel.ReportStatus.ERROR, "The report could not be written: " + e.getMessage());
        }
    }
}
