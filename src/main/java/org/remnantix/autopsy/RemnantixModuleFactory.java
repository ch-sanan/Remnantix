package org.remnantix.autopsy;

import java.util.List;
import java.util.logging.Level;
import org.remnantix.core.Text;
import org.remnantix.core.Trust;
import org.remnantix.detect.Activity;
import org.remnantix.detect.Analysis;
import org.remnantix.detect.Job;
import org.remnantix.store.Store;
import org.sleuthkit.autopsy.casemodule.Case;
import org.sleuthkit.autopsy.casemodule.NoCurrentCaseException;
import org.sleuthkit.autopsy.coreutils.Logger;
import org.sleuthkit.autopsy.ingest.DataSourceIngestModule;
import org.sleuthkit.autopsy.ingest.DataSourceIngestModuleProgress;
import org.sleuthkit.autopsy.ingest.IngestJobContext;
import org.sleuthkit.autopsy.ingest.IngestMessage;
import org.sleuthkit.autopsy.ingest.IngestModuleFactoryAdapter;
import org.sleuthkit.autopsy.ingest.IngestModuleIngestJobSettings;
import org.sleuthkit.autopsy.ingest.IngestServices;
import org.sleuthkit.datamodel.Content;
import org.sleuthkit.datamodel.SleuthkitCase;
import org.sleuthkit.datamodel.TskCoreException;

/** Adds "Remnantix" to the list of ingest modules. */
public final class RemnantixModuleFactory extends IngestModuleFactoryAdapter {

    @Override
    public String getModuleDisplayName() {
        return Store.MODULE;
    }

    @Override
    public String getModuleDescription() {
        return "Checks whether the evidence itself was tampered with (falsified dates, cleared or edited logs, wiped files) and shows what happened while "
                + "evidence was missing. Works best together with Recent Activity.";
    }

    @Override
    public String getModuleVersionNumber() {
        return Store.VERSION;
    }

    @Override
    public boolean isDataSourceIngestModuleFactory() {
        return true;
    }

    @Override
    public DataSourceIngestModule createDataSourceIngestModule(IngestModuleIngestJobSettings settings) {
        return new Module();
    }

    private static final class Module implements DataSourceIngestModule {

        private static final Logger LOG = Logger.getLogger(RemnantixModuleFactory.class.getName());
        private IngestJobContext context;

        @Override
        public void startUp(IngestJobContext ingest) {
            context = ingest;
        }

        @Override
        public ProcessResult process(Content source, DataSourceIngestModuleProgress progress) {
            progress.switchToIndeterminate();
            try {
                SleuthkitCase db = Case.getCurrentCaseThrows().getSleuthkitCase();
                Store store = new Store(db);
                Job job = Analysis.run(db, source.getId(), System.currentTimeMillis() / 1000.0, context::dataSourceIngestIsCancelled, progress::progress);
                if (context.dataSourceIngestIsCancelled()) {
                    return ProcessResult.OK;                   // keep the results of an earlier, complete run
                }
                progress.progress("Comparing with Autopsy's results");
                List<Activity> activity = Analysis.activity(job);
                Store.Summary s = store.save(job, activity, context.getJobId());
                tell(source, job, s);
                return ProcessResult.OK;
            } catch (NoCurrentCaseException | TskCoreException | RuntimeException e) {
                LOG.log(Level.SEVERE, "Remnantix could not check data source " + source.getId(), e);
                IngestServices.getInstance().postMessage(IngestMessage.createMessage(IngestMessage.MessageType.ERROR, Store.MODULE,
                        "Remnantix could not finish. The reason is in Autopsy's log (Help > Open Log Folder)."));
                return ProcessResult.ERROR;
            }
        }

        /** Autopsy shows a warning as one line in a small bubble, without any formatting, so this stays short and plain. */
        private static void tell(Content source, Job job, Store.Summary s) {
            long findings = job.findings.stream().filter(f -> f.confidence >= Trust.COUNTS).count();
            IngestServices.getInstance().postMessage(IngestMessage.createMessage(s.score() >= 20 ? IngestMessage.MessageType.WARNING : IngestMessage.MessageType.INFO,
                    Store.MODULE, "Evidence trust of " + Text.visible(source.getName()) + ": " + s.verdict(),
                    s.scoreText() + ", findings: " + findings + ". See Analysis Results > Evidence Tampering."));
        }
    }
}
