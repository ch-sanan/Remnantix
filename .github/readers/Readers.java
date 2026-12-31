import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Locale;
import org.remnantix.core.ByteSource;
import org.remnantix.parse.ExtJournal.Version;
import org.remnantix.parse.Lvm;
import org.remnantix.parse.OwnDisk;

/** Lists what Remnantix reads on an XFS or Btrfs disk: Readers.java image list. */
public final class Readers {

    public static void main(String[] args) throws Exception {
        try (RandomAccessFile f = new RandomAccessFile(args[0], "r"); var out = Files.newBufferedWriter(Path.of(args[1]))) {
            ByteSource s = new ByteSource() {
                @Override
                public long size() {
                    try {
                        return f.length();
                    } catch (java.io.IOException e) {
                        throw new java.io.UncheckedIOException(e);
                    }
                }

                @Override
                public int read(long offset, byte[] b, int n) throws java.io.IOException {
                    f.seek(offset);
                    int done = 0;
                    while (done < n) {
                        int k = f.read(b, done, n - done);
                        if (k <= 0) {
                            break;
                        }
                        done += k;
                    }
                    return done;
                }
            };
            var volumes = Lvm.volumes(s, new java.util.ArrayList<>());
            OwnDisk d = OwnDisk.open(volumes == null ? s : volumes.values().iterator().next());
            long start = System.nanoTime();
            d.past(() -> false);
            long[] n = new long[3];
            d.walk(x -> {
                n[0]++;
                Version v = d.expected(x);
                boolean edited = false;
                if (v != null) {
                    n[1]++;
                    edited = !v.sameTimes(x.version());
                    n[2] += edited ? 1 : 0;
                }
                String sum = "-";
                if (x.isFile() || x.isLink()) {
                    MessageDigest m = MessageDigest.getInstance0();
                    ByteSource c = d.content(x);
                    byte[] b = new byte[300_000];
                    long at = 0;
                    for (int k = c.read(0, b, b.length); k > 0; k = c.read(at, b, b.length)) {
                        m.update(b, 0, k);
                        at += k;
                    }
                    sum = HexFormat.of().formatHex(m.digest()).substring(0, 16) + (at == x.size() ? "" : " read " + at);
                }
                out.write(String.format(Locale.ROOT, "%s\t%o\t%d\t%d\t%.6f\t%.6f\t%.6f\t%.6f\t%s\t%s\t%d\n", x.path(), x.mode(), x.links(), x.isFolder() ? 0 : x.size(),
                        x.accessed(), x.modified(), x.changed(), x.created(), sum, edited ? "EDITED" : "", d.history.getOrDefault(x.key(), java.util.List.of()).size()));
            }, () -> false);
            System.out.printf(Locale.ROOT, "%s: %d names, %d older copies of %d records, %d records compared, %d edited, %.1f s, made %.0f, problems %s%n", d.type(), n[0], d.copies,
                    d.history.size(), n[1], n[2], (System.nanoTime() - start) / 1e9, d.made(), d.problems);
        }
    }

    /** SHA-256 without a checked exception. */
    private static final class MessageDigest {
        private final java.security.MessageDigest m;

        private MessageDigest(java.security.MessageDigest m) {
            this.m = m;
        }

        static MessageDigest getInstance0() {
            try {
                return new MessageDigest(java.security.MessageDigest.getInstance("SHA-256"));
            } catch (java.security.NoSuchAlgorithmException e) {
                throw new IllegalStateException(e);
            }
        }

        void update(byte[] b, int from, int n) {
            m.update(b, from, n);
        }

        byte[] digest() {
            return m.digest();
        }
    }
}
