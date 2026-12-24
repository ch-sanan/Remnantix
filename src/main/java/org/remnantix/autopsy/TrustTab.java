package org.remnantix.autopsy;

import java.awt.BorderLayout;
import java.awt.Component;
import java.io.IOException;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.logging.Level;
import javax.swing.JEditorPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.SwingWorker;
import javax.swing.text.html.HTMLEditorKit;
import javax.swing.text.html.StyleSheet;
import org.openide.nodes.Node;
import org.remnantix.detect.FileHistory;
import org.remnantix.store.FileCard;
import org.remnantix.store.Store;
import org.sleuthkit.autopsy.casemodule.Case;
import org.sleuthkit.autopsy.casemodule.NoCurrentCaseException;
import org.sleuthkit.autopsy.corecomponentinterfaces.DataContentViewer;
import org.sleuthkit.autopsy.coreutils.Logger;
import org.sleuthkit.datamodel.AbstractFile;
import org.sleuthkit.datamodel.BlackboardArtifact;
import org.sleuthkit.datamodel.TskCoreException;

/** The tab "Evidence Trust" below the file list: how far the selected file can be trusted, and why. */
public final class TrustTab extends JPanel implements DataContentViewer {

    private static final long serialVersionUID = 1L;
    private static final Logger LOG = Logger.getLogger(TrustTab.class.getName());

    private final JEditorPane text = new JEditorPane("text/html", "");
    private transient SwingWorker<String, String> worker;

    public TrustTab() {
        super(new BorderLayout());
        // A style of its own: Swing shares one style between all HTML views, and Autopsy changes that one.
        HTMLEditorKit kit = new HTMLEditorKit();
        StyleSheet style = new StyleSheet();
        for (String rule : FileCard.STYLE) {
            style.addRule(rule);
        }
        kit.setStyleSheet(style);
        text.setEditorKit(kit);
        text.setEditable(false);
        add(new JScrollPane(text), BorderLayout.CENTER);
    }

    private static AbstractFile file(Node node) {
        return node == null ? null : node.getLookup().lookup(AbstractFile.class);
    }

    @Override
    public void setNode(Node node) {
        stop();
        AbstractFile file = file(node);
        if (file == null) {
            text.setText("");
            return;
        }
        text.setText(FileCard.message("Reading..."));
        worker = new SwingWorker<>() {
            @Override
            protected String doInBackground() throws NoCurrentCaseException, TskCoreException, IOException {
                org.sleuthkit.datamodel.SleuthkitCase db = Case.getCurrentCaseThrows().getSleuthkitCase();
                String path = file.getUniquePath();
                Store store = new Store(db);
                boolean checked = store.summary(file.getDataSourceObjectId()) != null;
                List<Store.Saved> findings = store.findingsOf(file.getId());
                FileHistory history = FileHistory.of(db, file);
                if (history.times == null || !history.hasJournal()) {
                    return FileCard.html(path, checked, findings, history, List.of());
                }
                publish(FileCard.html(path, checked, findings, history, null));
                return FileCard.html(path, checked, findings, history, history.events(this::isCancelled));
            }

            @Override
            protected void process(List<String> pages) {
                if (!isCancelled() && !isDone()) {
                    show(pages.get(pages.size() - 1));
                }
            }

            @Override
            protected void done() {
                try {
                    show(get());
                } catch (CancellationException e) {
                    return;                                    // another file was selected
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } catch (ExecutionException e) {
                    LOG.log(Level.WARNING, "The history of file " + file.getId() + " could not be read", e);
                    show(FileCard.message("The history of this file could not be read: " + e.getCause().getMessage()));
                }
            }
        };
        worker.execute();
    }

    private void show(String html) {
        text.setText(html);
        text.setCaretPosition(0);
    }

    private void stop() {
        if (worker != null) {
            worker.cancel(true);
            worker = null;
        }
    }

    @Override
    public String getTitle() {
        return "Evidence Trust";
    }

    @Override
    public String getToolTip() {
        return "Shows whether this file's dates can be trusted, and its history in the NTFS change journal";
    }

    @Override
    public DataContentViewer createInstance() {
        return new TrustTab();
    }

    @Override
    public Component getComponent() {
        return this;
    }

    @Override
    public void resetComponent() {
        stop();
        text.setText("");
    }

    @Override
    public boolean isSupported(Node node) {
        AbstractFile f = file(node);
        return f != null && !f.isVirtual() && f.getName() != null && !f.getName().equals(".") && !f.getName().equals("..");
    }

    /** Opens by itself only for a Remnantix result. */
    @Override
    public int isPreferred(Node node) {
        BlackboardArtifact a = node.getLookup().lookup(BlackboardArtifact.class);
        return a != null && a.getArtifactTypeName().startsWith("REMNANTIX_") ? 9 : 0;
    }
}
