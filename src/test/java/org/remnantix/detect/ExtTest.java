package org.remnantix.detect;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import org.junit.AfterClass;
import org.junit.BeforeClass;
import org.junit.Test;
import org.remnantix.testdata.Disks;
import org.remnantix.testdata.TestCase;

/** Older copies of file records in the journal of ext4. The journal is written here byte by byte. */
public class ExtTest {

    private static final int BLOCK = 4096;
    private static final int LENGTH = 24;
    private static final int LATER = 1_780_200_000;
    private static TestCase box;

    private byte[] disk;
    private ByteBuffer b;
    private int journal;
    private int next = 1;
    private int transaction = 5;

    @BeforeClass
    public static void open() throws Exception {
        box = new TestCase();
    }

    @AfterClass
    public static void close() throws Exception {
        box.close();
    }

    /** Gives the healthy disk a journal in unused blocks at its end. */
    private void start() throws Exception {
        disk = Files.readAllBytes(Disks.linux("clean", box.folder.resolve("ext" + System.nanoTime() + ".img")));
        b = ByteBuffer.wrap(disk).order(ByteOrder.LITTLE_ENDIAN);
        journal = disk.length / BLOCK - LENGTH - 8;
        for (int i = journal * BLOCK; i < (journal + LENGTH) * BLOCK; i++) {
            assertEquals("The end of the test disk is unused", 0, disk[i]);
        }
        b.putInt(1024 + 92, b.getInt(1024 + 92) | 4).putInt(1024 + 224, 8);
        int r = record(8);
        b.putShort(r, (short) 0x8180).putInt(r + 4, LENGTH * BLOCK).putShort(r + 26, (short) 1).putInt(r + 32, 0x80000);
        b.putShort(r + 40, (short) 0xF30A).putShort(r + 42, (short) 1).putShort(r + 44, (short) 4);
        b.putInt(r + 52, 0).putShort(r + 56, (short) LENGTH).putInt(r + 60, journal);
        block(0, 4, 0);
        big(0, 12, BLOCK, LENGTH, 1);
    }

    private int record(int number) {
        int group = (number - 1) / b.getInt(1024 + 40);
        return b.getInt(BLOCK + group * 32 + 8) * BLOCK + (number - 1) % b.getInt(1024 + 40) * 256;
    }

    private void block(int at, int type, int number) {
        big(at, 0, 0xC03B3998, type, number);
    }

    private void big(int at, int offset, int... values) {
        for (int v : values) {
            b.putInt((journal + at) * BLOCK + offset, Integer.reverseBytes(v));
            offset += 4;
        }
    }

    /** Linux writes the block that holds this record: a list, the copy, and the end mark with the time. */
    private void commit(int number, int time) {
        int source = record(number) / BLOCK;
        block(next, 1, transaction);
        big(next, 12, source, 8);
        System.arraycopy(disk, source * BLOCK, disk, (journal + next + 1) * BLOCK, BLOCK);
        block(next + 2, 2, transaction++);
        big(next + 2, 48, 0, time);
        next += 3;
    }

    private int number(String name) throws Exception {
        Path image = Disks.linux("clean", box.folder.resolve("find" + System.nanoTime() + ".img"));
        long source = box.add(image);
        return (int) box.db.findAllFilesWhere("name = '" + name + "' AND data_source_obj_id = " + source).get(0).getMetaAddr();
    }

    private Job check() throws Exception {
        Job job = box.check(box.add(Files.write(box.folder.resolve("journal" + System.nanoTime() + ".img"), disk)));
        assertTrue(job.notes.toString(), job.notes.stream().noneMatch(n -> n.contains("stopped early")));
        return job;
    }

    private static List<String> rules(Job job) {
        return job.findings.stream().filter(f -> f.confidence >= 0.4).map(f -> f.rule.id()).sorted().toList();
    }

    @Test
    public void healthy() throws Exception {
        int file = number("f0.txt");
        start();
        commit(file, LATER);
        b.putInt(record(file) + 12, LATER + 50).putInt(record(file) + 16, LATER + 50);
        commit(file, LATER + 51);
        Job job = check();
        assertEquals(List.of(), rules(job));
        assertTrue(job.checked.toString(), job.checked.toString().contains("Journal of the ext4 file system"));
    }

    @Test
    public void allDatesChangedAlikeOnTheDisk() throws Exception {
        int file = number("f0.txt");
        start();
        commit(file, LATER);
        int r = record(file);
        int real = b.getInt(r + 16);
        for (int at : new int[]{8, 12, 16, 144}) {
            b.putInt(r + at, 1_780_004_000);
        }
        Job job = check();
        assertEquals(List.of("EXT-EDITED"), rules(job));
        assertEquals(org.remnantix.core.Text.date(real), job.findings.get(0).evidence.get("Real modified date"));
    }

    @Test
    public void waitingChangesAreNotCompared() throws Exception {
        int file = number("f0.txt");
        start();
        commit(file, LATER);
        b.putInt(record(file) + 16, 1_780_004_500);
        b.putInt(1024 + 96, b.getInt(1024 + 96) | 4);          // the computer lost its power
        assertEquals(List.of(), rules(check()));
    }

    @Test
    public void dateSetBackWithTouch() throws Exception {
        int file = number("f0.txt");
        start();
        commit(file, LATER);
        b.putInt(record(file) + 12, LATER + 50).putInt(record(file) + 16, 1_600_000_000);
        commit(file, LATER + 51);
        assertEquals(List.of("EXT-DATE-SET-BACK"), rules(check()));
    }

    /** What copying over a file does: new content, then at once the date of the original. */
    @Test
    public void copyingOverAFileIsOnlyALead() throws Exception {
        int file = number("f0.txt");
        start();
        b.putInt(record(file) + 12, LATER).putInt(record(file) + 16, LATER);
        commit(file, LATER);
        b.putInt(record(file) + 12, LATER + 1).putInt(record(file) + 16, 1_600_000_000);
        commit(file, LATER + 1);
        Job job = check();
        assertEquals(List.of(), rules(job));
        assertEquals(1, job.findings.stream().filter(f -> f.rule.id().equals("EXT-DATE-SET-BACK")).count());
    }

    /** A file made now, then at once given a modified date from before it was created: a backdate, not a copy. */
    @Test
    public void freshFileBackdatedWithTouch() throws Exception {
        int file = number("f0.txt");
        start();
        int r = record(file);
        b.putInt(r + 12, LATER).putInt(r + 16, LATER).putInt(r + 144, LATER);   // change, modified and creation date all the same moment
        commit(file, LATER);
        b.putInt(r + 12, LATER + 1).putInt(r + 16, 1_600_000_000);              // moments later only the modified date is set back, to before creation
        commit(file, LATER + 1);
        assertEquals(List.of("EXT-DATE-SET-BACK"), rules(check()));
    }

    @Test
    public void shortenedLog() throws Exception {
        int file = number("auth.log");
        start();
        commit(file, LATER);
        int size = b.getInt(record(file) + 4);
        b.putInt(record(file) + 4, size / 2).putInt(record(file) + 12, LATER + 50).putInt(record(file) + 16, LATER + 50);
        commit(file, LATER + 51);
        Job job = check();
        assertTrue(rules(job).toString(), rules(job).contains("EXT-LOG-CUT"));
        assertTrue(job.findings.stream().anyMatch(f -> String.valueOf(size).equals(f.evidence.get("Size before"))));
    }

    @Test
    public void aBrokenJournalDoesNoHarm() throws Exception {
        int file = number("f0.txt");
        for (int seed = 0; seed < 12; seed++) {
            start();
            next = 1;
            commit(file, LATER);
            commit(file, LATER + 9);
            java.util.Random random = new java.util.Random(seed);
            for (int i = 0; i < 40; i++) {
                disk[journal * BLOCK + random.nextInt(7 * BLOCK / 64) * 64 + random.nextInt(64)] = (byte) random.nextInt();
            }
            check();
        }
        start();
        Arrays.fill(disk, journal * BLOCK, (journal + LENGTH) * BLOCK, (byte) 0xFF);
        assertEquals(List.of(), rules(check()));
    }
}
