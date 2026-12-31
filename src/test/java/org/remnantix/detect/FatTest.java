package org.remnantix.detect;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Random;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.AfterClass;
import org.junit.BeforeClass;
import org.junit.Test;
import org.remnantix.core.Finding;
import org.remnantix.core.Order;
import org.remnantix.core.Rule;
import org.remnantix.testdata.FatDisk;
import org.remnantix.testdata.FatDisk.Place;
import org.remnantix.testdata.TestCase;

/** False dates on USB sticks. */
public class FatTest {

    private static final double DAY = 86_400;
    private static final double START = 1_780_000_000;         // the stick is formatted
    private static TestCase box;

    private FatDisk disk;
    private Place folder;
    private final Place[] files = new Place[40];

    @BeforeClass
    public static void open() throws Exception {
        box = new TestCase();
    }

    @AfterClass
    public static void close() throws Exception {
        box.close();
    }

    /** Twenty days of use: files are copied to the stick, most of them with an older modified date. */
    private void stick(boolean extended) {
        Random r = new Random(3);
        disk = new FatDisk(extended, START);
        folder = disk.folder(disk.root(), "PHOTOS", START + 60.31);
        for (int i = 0; i < files.length; i++) {
            double t = START + 100 + i * DAY / 2 + r.nextInt(3000) + r.nextInt(99) / 100.0 + 0.01;
            files[i] = disk.file(i % 4 == 3 ? disk.root() : folder, "F" + i + ".TXT", t, i % 3 == 0 ? t : t - r.nextInt(500) * DAY);
        }
    }

    private List<Finding> check() throws Exception {
        Job job = box.check(box.add(disk.write(box.folder.resolve("fat" + System.nanoTime() + ".img"))));
        assertTrue(job.notes.toString(), job.complete);
        assertTrue(job.checked.toString(), job.checked.stream().anyMatch(c -> c.contains("dates of 41 files and folders")));
        return job.findings;
    }

    private void expect(Rule rule, double confidence, String path) throws Exception {
        List<Finding> all = check();
        assertEquals(all.toString(), 1, all.size());
        Finding f = all.get(0);
        assertEquals(rule, f.rule);
        assertEquals(confidence, f.confidence, 0.001);
        assertEquals(path, f.path);
        assertTrue("belongs to the file itself", box.db.getContentById(f.objectId).getName().equals(path.substring(path.lastIndexOf('/') + 1)));
    }

    @Test
    public void ordinaryStickIsQuiet() throws Exception {
        for (boolean extended : new boolean[]{false, true}) {
            stick(extended);
            assertEquals(List.of(), check());
        }
    }

    @Test
    public void creationDateSetBack() throws Exception {
        for (boolean extended : new boolean[]{false, true}) {
            stick(extended);
            disk.dates(files[25], START + 3 * DAY, START + 3 * DAY);
            expect(Rule.FAT_ORDER, 0.8, "/PHOTOS/F25.TXT");
            stick(extended);
            disk.dates(files[25], START + 3 * DAY + 0.37, START + 3 * DAY);
            expect(Rule.FAT_ORDER, 0.65, "/PHOTOS/F25.TXT");
        }
    }

    @Test
    public void creationDateInTheFuture() throws Exception {
        stick(true);
        disk.dates(files[25], TestCase.NOW + 300 * DAY + 0.5, START);
        expect(Rule.FAT_ORDER, 0.7, "/PHOTOS/F25.TXT");
    }

    @Test
    public void savedAgainOrMovedIsNormal() throws Exception {
        stick(false);
        Place moved = disk.file(disk.folder(disk.root(), "OTHER", START + 21 * DAY + 0.3), "NEW.TXT", START + 21 * DAY + 5.2, START);
        disk.dates(moved, START + 21 * DAY + 5.2, START);
        disk.edit(files[5], 26, 0x2C);                         // saved again: another place on the disk, the same place in the folder
        disk.edit(files[5], 27, 0x05);
        Job job = box.check(box.add(disk.write(box.folder.resolve("saved.img"))));
        assertEquals(List.of(), job.findings);
    }

    @Test
    public void folderWithTwoDates() throws Exception {
        stick(false);
        disk.dates(folder, START - 400 * DAY, START - 400 * DAY);
        List<Finding> all = check();
        assertTrue(all.toString(), all.stream().anyMatch(f -> f.rule == Rule.FAT_FOLDER_DATE && f.confidence == 0.8 && f.path.equals("/PHOTOS")));
    }

    @Test
    public void hexEditorForgetsTheChecksum() throws Exception {
        stick(true);
        disk.edit(files[7], 13, 0x0A);
        expect(Rule.FAT_EDITED, 0.85, "/F7.TXT");
    }

    @Test
    public void orderFindsTheFalseOnes() {
        assertEquals(List.of(0.0, 0.0, 0.0, -3.0, 0.0), java.util.Arrays.stream(Order.misplaced(new double[]{1, 3, 4, 1, 5})).boxed().toList());
        assertEquals(List.of(0.0, 94.0, 0.0, 0.0), java.util.Arrays.stream(Order.misplaced(new double[]{1, 99, 5, 6})).boxed().toList());
        assertEquals(0, Order.misplaced(new double[0]).length);
    }

    @Test
    public void documentsKnowWhenTheyWereSaved() throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (ZipOutputStream z = new ZipOutputStream(out)) {
            z.putNextEntry(new ZipEntry("word/document.xml"));
            z.write(new byte[100]);
            z.putNextEntry(new ZipEntry("docProps/core.xml"));
            z.write("<cp:x><dcterms:modified xsi:type=\"dcterms:W3CDTF\">2026-03-04T05:06:07Z</dcterms:modified></cp:x>".getBytes(StandardCharsets.UTF_8));
        }
        assertEquals(1_772_600_767, DocCheck.saved(out.toByteArray()), 0);
        assertEquals(1_772_600_767 - 5 * 3600, DocCheck.saved("%PDF-1.4 /ModDate (D:20250101000000Z) .. /ModDate(D:20260304050607+05'00')".getBytes(StandardCharsets.US_ASCII)), 0);
        assertEquals(0, DocCheck.saved("%PDF-1.4".getBytes(StandardCharsets.US_ASCII)), 0);
    }
}
