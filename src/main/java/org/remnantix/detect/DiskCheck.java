package org.remnantix.detect;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.remnantix.core.ByteSource;
import org.remnantix.core.Bytes;
import org.remnantix.core.Finding;
import org.remnantix.core.Rule;
import org.sleuthkit.datamodel.AbstractFile;
import org.sleuthkit.datamodel.Content;
import org.sleuthkit.datamodel.FileSystem;
import org.sleuthkit.datamodel.Image;
import org.sleuthkit.datamodel.Pool;
import org.sleuthkit.datamodel.TskCoreException;
import org.sleuthkit.datamodel.Volume;
import org.sleuthkit.datamodel.VolumeSystem;

/** Names the parts of a disk that nobody could look into, and finds the names that wiping tools leave on any file system. */
final class DiskCheck {

    /** SDelete renames a file to AAAA.AAA, BBBB.BBB and so on; the last name stays. FAT loses the first letter of a deleted name. */
    private static final Pattern LETTERS = Pattern.compile("[_Z]Z{3,}(?:\\.Z+)?");
    /** 'shred -u' renames a file to 0000, 000 and so on. */
    private static final Pattern ZEROS = Pattern.compile("[_0]0{3,}");
    private static final int SAMPLE = 72 << 10;
    /** Smaller partitions without files hold start programs or are kept free. */
    private static final long SMALL = 64L << 20;

    private DiskCheck() {
    }

    static void run(Job job) throws TskCoreException {
        names(job);
        if (job.db.getContentById(job.source) instanceof Image image) {
            parts(job, image);
        }
    }

    // ---------------------------------------------------------------- names

    private static void names(Job job) throws TskCoreException {
        Set<Long> seen = new HashSet<>();                      // file systems whose change journal already shows the wiping
        for (Finding f : job.findings) {
            if (f.rule == Rule.USN_SECURE_WIPE && job.db.getContentById(f.objectId) instanceof AbstractFile a) {
                seen.add(a.getFileSystemObjectId().orElse(0L));
            }
        }
        Map<String, List<AbstractFile>> folders = new HashMap<>();
        for (AbstractFile f : job.files("dir_flags = 2 AND type = 0 AND (name LIKE '_ZZZ%' OR name LIKE '_000%')")) {
            boolean letters = LETTERS.matcher(f.getName()).matches();
            if ((letters || ZEROS.matcher(f.getName()).matches()) && !seen.contains(f.getFileSystemObjectId().orElse(0L))) {
                folders.computeIfAbsent(letters + "/" + f.getFileSystemObjectId().orElse(0L) + f.getParentPath(), k -> new ArrayList<>()).add(f);
            }
        }
        int listed = 0;
        for (Map.Entry<String, List<AbstractFile>> e : folders.entrySet()) {
            if (listed++ == Job.LIMIT) {
                break;
            }
            boolean letters = e.getKey().startsWith("true");
            List<AbstractFile> files = e.getValue();
            AbstractFile f = files.get(0);
            boolean series = files.stream().map(x -> x.getName().length()).distinct().count() > 1;
            job.add(new Finding(Rule.WIPED_NAME, f.getId(), Job.path(f), letters ? 0.7 : series ? 0.6 : 0.3, letters
                    ? "Before deleting a file, Sysinternals SDelete renames it 26 times, from A to Z, to hide the original name. The last name is left here."
                    : "Before deleting a file, 'shred -u' renames it to zeros, one shorter each time, to hide the original name."))
                    .at(f.getMtime()).with("Such names in this folder", files.size());
        }
    }

    // ---------------------------------------------------------------- parts of the disk

    private static void parts(Job job, Image image) throws TskCoreException {
        Set<String> plain = new HashSet<>();
        for (FileSystem fs : job.db.getImageFileSystems(image)) {
            String type = fs.getFsType().name().replace("TSK_FS_TYPE_", "");
            boolean start = fs.getParent() instanceof Volume v && v.getDescription().toUpperCase(java.util.Locale.ROOT).contains("EFI");
            if (!start && (type.startsWith("FAT") || type.startsWith("EXFAT") || type.startsWith("HFS") || type.startsWith("APFS") || type.startsWith("YAFFS")
                    || type.startsWith("FFS"))) {
                plain.add(type.startsWith("FAT") ? "FAT" : type.replace("EXFAT", "exFAT"));
            }
        }
        for (String type : plain) {
            job.notes.add("The disk has a part with the file system " + type + ". Remnantix cannot recognise falsified file dates there" + (type.endsWith("FAT")
                    ? ", because " + type + " keeps each date only once and has no journal." : "."));
        }
        List<VolumeSystem> tables = image.getVolumeSystems();
        if (tables.isEmpty()) {
            if (image.getFileSystems().isEmpty() && image.getChildren().stream().noneMatch(Pool.class::isInstance)) {
                closed(job, image, "The disk", image.getSize());
            }
            return;
        }
        for (VolumeSystem table : tables) {
            for (Volume v : table.getVolumes()) {
                boolean used = (v.getFlags() & 1) != 0;
                if (used && v.getFileSystems().isEmpty() && v.getChildren().stream().noneMatch(Pool.class::isInstance)) {
                    closed(job, v, "Partition " + v.getAddr() + " (" + v.getDescription() + ")", v.getLength() * table.getBlockSize());
                }
            }
        }
    }

    /** A part in which Autopsy found no files. */
    private static void closed(Job job, Content part, String name, long size) {
        byte[] b = new byte[SAMPLE];
        byte[] middle = new byte[SAMPLE];
        try {
            ByteSource s = ByteSource.of(part);
            if (s.read(0, b, b.length) < 4096) {
                return;
            }
            if (size > 4L * SAMPLE) {
                s.read(size / 2 / 4096 * 4096, middle, middle.length);
            }
        } catch (IOException e) {
            job.missed(name + " could not be read: " + e.getMessage());
            return;
        }
        String locked = Bytes.is(b, 3, "-FVE-FS-") || Bytes.is(b, 3, "MSWIN4.1") && Bytes.i32(b, 424) == 0x4967D63B ? "BitLocker" : Bytes.is(b, 0, "LUKS") ? "LUKS" : null;
        if (locked != null) {
            job.missed(name + " is encrypted with " + locked + ". Nothing in it was checked. Unlock it first and add the unlocked disk to the case.");
            return;
        }
        String system = Bytes.is(b, 0, "XFSB") ? "XFS" : Bytes.is(b, 65536 + 64, "_BHRfS_M") ? "Btrfs" : Bytes.is(b, 3, "ReFS") ? "ReFS"
                : Bytes.i32(b, 1024) == 0xF2F52010 ? "F2FS" : Bytes.is(b, 32, "NXSB") ? "APFS" : Bytes.is(b, 512, "LABELONE") ? "LVM" : null;
        if (system != null) {
            job.missed(name + " uses " + system + ", which Autopsy did not open. Nothing in it was checked.");
        } else if (size >= SMALL && random(b) && random(middle)) {
            job.missed(name + " has no known file system and looks like random data. It may be encrypted (for example with VeraCrypt) or wiped. Nothing in it was checked.");
        }
    }

    /** True when all byte values are about equally frequent, as only in encrypted or random data. */
    static boolean random(byte[] b) {
        int[] n = new int[256];
        for (byte x : b) {
            n[x & 0xFF]++;
        }
        double expected = b.length / 256.0;
        double chi = 0;
        for (int x : n) {
            chi += (x - expected) * (x - expected) / expected;
        }
        return chi < 400;                                      // 255 on average, above 400 practically never
    }
}
