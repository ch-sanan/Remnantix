package org.remnantix.testdata;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Statement;

/** A Chrome history file, so that Autopsy's own Recent Activity module has something to extract. */
public final class Browser {

    public static final String PATH = "/Users/bob/AppData/Local/Google/Chrome/User Data/Default/History";

    private Browser() {
    }

    /** @param visits pairs of address and time; the page title is the address without "https://" */
    public static byte[] history(Object... visits) throws IOException {
        Path file = Files.createTempFile("history", ".db");
        try {
            try (Connection c = DriverManager.getConnection("jdbc:sqlite:" + file); Statement s = c.createStatement()) {
                s.executeUpdate("CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR)");
                s.executeUpdate("INSERT INTO meta VALUES('version','70')");
                s.executeUpdate("CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER DEFAULT 0 NOT NULL, "
                        + "typed_count INTEGER DEFAULT 0 NOT NULL, last_visit_time INTEGER NOT NULL, hidden INTEGER DEFAULT 0 NOT NULL)");
                s.executeUpdate("CREATE TABLE visits(id INTEGER PRIMARY KEY AUTOINCREMENT, url INTEGER NOT NULL, visit_time INTEGER NOT NULL, from_visit INTEGER, "
                        + "transition INTEGER DEFAULT 0 NOT NULL, segment_id INTEGER, visit_duration INTEGER DEFAULT 0 NOT NULL)");
                s.executeUpdate("CREATE TABLE downloads(id INTEGER PRIMARY KEY, guid VARCHAR NOT NULL, current_path LONGVARCHAR NOT NULL, target_path LONGVARCHAR NOT NULL, "
                        + "start_time INTEGER NOT NULL, received_bytes INTEGER NOT NULL, total_bytes INTEGER NOT NULL, state INTEGER NOT NULL, danger_type INTEGER NOT NULL, "
                        + "interrupt_reason INTEGER NOT NULL, hash BLOB NOT NULL, end_time INTEGER NOT NULL, opened INTEGER NOT NULL)");
                s.executeUpdate("CREATE TABLE downloads_url_chains(id INTEGER NOT NULL, chain_index INTEGER NOT NULL, url LONGVARCHAR NOT NULL, PRIMARY KEY (id, chain_index))");
                try (PreparedStatement url = c.prepareStatement("INSERT INTO urls(url, title, visit_count, last_visit_time) VALUES(?, ?, 1, ?)");
                        PreparedStatement visit = c.prepareStatement("INSERT INTO visits(url, visit_time, from_visit, transition) VALUES(?, ?, 0, 1)")) {
                    for (int i = 0; i < visits.length; i += 2) {
                        String address = (String) visits[i];
                        long time = NtfsDisk.ticks((Double) visits[i + 1]) / 10;
                        url.setString(1, address);
                        url.setString(2, address.replace("https://", ""));
                        url.setLong(3, time);
                        url.executeUpdate();
                        visit.setInt(1, i / 2 + 1);
                        visit.setLong(2, time);
                        visit.executeUpdate();
                    }
                }
            } catch (SQLException e) {
                throw new IOException(e);
            }
            return Files.readAllBytes(file);
        } finally {
            Files.deleteIfExists(file);
        }
    }
}
