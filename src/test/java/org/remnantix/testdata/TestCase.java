package org.remnantix.testdata;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Comparator;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;
import org.remnantix.detect.Analysis;
import org.remnantix.detect.Job;
import org.sleuthkit.datamodel.SleuthkitCase;
import org.sleuthkit.datamodel.SleuthkitJNI;
import org.sleuthkit.datamodel.TskCoreException;
import org.sleuthkit.datamodel.TskDataException;

/** A real case database, filled by Autopsy's own engine but without its window. */
public final class TestCase implements AutoCloseable {

    /** 1 January 2027: later than everything on the test disks. */
    public static final double NOW = 1_798_761_600;

    public final Path folder;
    public final SleuthkitCase db;

    public TestCase() throws IOException, TskCoreException {
        folder = Files.createTempDirectory("remnantix");
        db = SleuthkitCase.newCase(folder.resolve("case.db").toString());
    }

    @SuppressWarnings("deprecation")
    public long add(Path image) throws TskCoreException {
        SleuthkitJNI.CaseDbHandle.AddImageProcess p = db.makeAddImageProcess("UTC", true, false, "");
        try {
            p.run(UUID.randomUUID().toString(), new String[]{image.toString()}, 0);
        } catch (TskDataException e) {
            if (!e.getMessage().contains("Encryption detected") && !e.getMessage().contains("Cannot determine file system type")) {
                throw new TskCoreException("the engine complains about " + image.getFileName() + ": " + e.getMessage(), e);
            }
        }
        return p.commit();
    }

    public long add(NtfsDisk disk) throws IOException, TskCoreException {
        return add(disk.write(folder.resolve("disk" + System.nanoTime() + ".img")));
    }

    /** A data source without any file. */
    public long emptySource() throws TskCoreException {
        SleuthkitCase.CaseDbTransaction t = db.beginTransaction();
        long id = db.addLocalFilesDataSource(UUID.randomUUID().toString(), "empty", "UTC", t).getId();
        t.commit();
        return id;
    }

    public Job check(long source) {
        return Analysis.run(db, source, NOW, () -> false, s -> { });
    }

    /** Changes the case database directly, to make files with other dates. */
    public int sql(String update) throws SQLException {
        try (Connection c = DriverManager.getConnection("jdbc:sqlite:" + folder.resolve("case.db")); Statement s = c.createStatement()) {
            return s.executeUpdate(update);
        }
    }

    @Override
    public void close() throws IOException {
        db.close();
        List<Path> all;
        try (Stream<Path> s = Files.walk(folder)) {
            all = s.sorted(Comparator.reverseOrder()).toList();
        }
        for (Path p : all) {
            try {
                Files.deleteIfExists(p);
            } catch (IOException e) {
                p.toFile().deleteOnExit();                     // Windows keeps the image open until the program ends
            }
        }
    }
}
