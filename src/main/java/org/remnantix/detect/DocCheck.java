package org.remnantix.detect;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.DateTimeException;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import org.remnantix.core.Finding;
import org.remnantix.core.Rule;
import org.remnantix.core.Text;
import org.sleuthkit.datamodel.TskCoreException;

/**
 * Office and PDF documents note inside themselves when they were last saved. A file cannot be older than its own content, and copying keeps
 * the modified date, so an older file date was set by hand. This works on every file system.
 */
final class DocCheck {

    static final Pattern NAMES = Pattern.compile(".*\\.(?:doc[xm]|xls[xm]|ppt[xm]|od[tsp]|pdf)", Pattern.CASE_INSENSITIVE);
    private static final Pattern OFFICE = Pattern.compile("<dcterms:modified[^>]*>\\s*([^<\\s]+)\\s*<|<dc:date>\\s*([^<\\s]+)\\s*<");
    private static final Pattern PDF = Pattern.compile("/ModDate\\s*\\(D:(\\d{14})(?:([+-]\\d\\d)'?(\\d\\d)|Z)?|<xmp:ModifyDate>\\s*([^<\\s]+)\\s*<");
    private static final int MOST = 3000;
    private static final int LARGEST = 24 << 20;
    /** FAT dates have no time zone, so they can be off by some hours. */
    private static final double CLEAR = 1.5 * 86_400;

    private DocCheck() {
    }

    static void run(Job job) throws TskCoreException {
        List<Finding> found = new ArrayList<>();
        int read = 0;
        for (Item f : job.items("extension IN ('docx', 'docm', 'xlsx', 'xlsm', 'pptx', 'pptm', 'odt', 'ods', 'odp', 'pdf') AND meta_type = 1 AND type = 0 AND size BETWEEN 500 AND "
                + LARGEST + " AND mtime > 0 AND LOWER(parent_path) NOT LIKE '/windows/%' AND LOWER(parent_path) NOT LIKE '/program files%'",
                i -> NAMES.matcher(i.name).matches() && i.size >= 500 && i.size <= LARGEST && i.node.isFile())) {
            if (job.cancelled.getAsBoolean() || read == MOST) {
                break;
            }
            read++;
            double saved;
            try {
                saved = saved(f.bytes().readAll(LARGEST));
            } catch (IOException e) {
                continue;                                      // damaged, or protected with a password
            }
            if (saved > f.modified + CLEAR && saved < job.now + 86_400) {
                found.add(new Finding(Rule.DOC_NEWER, f.id, f.path(), 0.6, "The document itself says that it was saved " + Text.duration(saved - f.modified) + " after the modified date "
                        + "of the file. Copying does not cause this: a file cannot be older than its content, so the file date was set back, or the clock was wrong when the "
                        + "document was saved.").at(saved).with("Saved, by the document", Text.date(saved)).with("Modified date of the file", Text.date(f.modified)));
            }
        }
        for (Finding f : found.size() > Job.LEADS ? found.subList(0, Job.LEADS) : found) {
            job.add(f).with("Such documents", found.size() > 1 ? found.size() : null);
        }
        if (read > 0) {
            job.checked.add(read + " Office and PDF documents against the date saved inside them");
        }
    }

    /** When the document was saved last, by its own words; 0 when it does not say. */
    static double saved(byte[] b) throws IOException {
        if (b.length > 4 && b[0] == '%' && b[1] == 'P') {
            double last = 0;
            Matcher m = PDF.matcher(new String(b, StandardCharsets.ISO_8859_1));
            while (m.find()) {
                last = Math.max(last, m.group(4) != null ? time(m.group(4)) : time(m.group(1).replaceFirst("(....)(..)(..)(..)(..)(..)", "$1-$2-$3T$4:$5:$6")
                        + (m.group(2) == null ? "Z" : m.group(2) + ":" + m.group(3))));
            }
            return last;
        }
        try (ZipInputStream z = new ZipInputStream(new ByteArrayInputStream(b))) {
            for (ZipEntry e = z.getNextEntry(); e != null; e = z.getNextEntry()) {
                if (e.getName().equals("docProps/core.xml") || e.getName().equals("meta.xml")) {
                    Matcher m = OFFICE.matcher(new String(z.readNBytes(1 << 20), StandardCharsets.UTF_8));
                    return m.find() ? time(m.group(1) != null ? m.group(1) : m.group(2)) : 0;
                }
            }
        } catch (IllegalArgumentException e) {
            throw new IOException(e);
        }
        return 0;
    }

    private static double time(String s) {
        try {
            String zoned = s.matches(".*(?:Z|[+-]\\d\\d:\\d\\d)") ? s : s + "Z";
            return OffsetDateTime.parse(zoned, DateTimeFormatter.ISO_OFFSET_DATE_TIME).toEpochSecond();
        } catch (DateTimeException e) {
            return 0;
        }
    }
}
