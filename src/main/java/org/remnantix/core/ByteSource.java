package org.remnantix.core;

import java.io.IOException;
import java.util.Arrays;
import org.sleuthkit.datamodel.AbstractFile;
import org.sleuthkit.datamodel.Content;
import org.sleuthkit.datamodel.TskCoreException;

/** Bytes that can be read at any position: a file inside the case, or an array in a test. */
public interface ByteSource {

    /** How often a failed read is tried. */
    int ATTEMPTS = 5;

    long size();

    /** Reads up to {@code length} bytes; returns how many were read, 0 at the end. */
    int read(long offset, byte[] buffer, int length) throws IOException;

    /** Everything, or the first {@code limit} bytes. */
    default byte[] readAll(int limit) throws IOException {
        byte[] b = new byte[(int) Math.min(Math.max(0, size()), limit)];
        int n = read(0, b, b.length);
        return n == b.length ? b : Arrays.copyOf(b, n);
    }

    static ByteSource of(byte[] data) {
        return new ByteSource() {
            @Override
            public long size() {
                return data.length;
            }

            @Override
            public int read(long offset, byte[] buffer, int length) {
                if (offset < 0 || offset >= data.length) {
                    return 0;
                }
                int n = (int) Math.min(length, data.length - offset);
                System.arraycopy(data, (int) offset, buffer, 0, n);
                return n;
            }
        };
    }

    /** A file of the case, read through Autopsy. */
    static ByteSource of(Content content) {
        return new ByteSource() {
            @Override
            public long size() {
                return content.getSize();
            }

            @Override
            public int read(long offset, byte[] buffer, int length) throws IOException {
                int done = 0;
                byte[] part = buffer;
                while (done < length && offset + done < content.getSize()) {
                    if (done > 0) {
                        part = new byte[length - done];
                    }
                    int n = piece(part, offset + done, Math.min(length - done, content.getSize() - offset - done));
                    if (n <= 0 && done == 0) {
                        throw new IOException(content.getName() + " could not be read: Autopsy returned no data at byte " + offset);
                    }
                    if (n <= 0) {
                        break;
                    }
                    if (done > 0) {
                        System.arraycopy(part, 0, buffer, done, n);
                    }
                    done += n;
                }
                return done;
            }

            /**
             * Autopsy's engine sometimes forgets an open file when another one is closed at the same moment, and then
             * reports "Invalid file handle". The file itself is fine and only has to be opened again.
             */
            private int piece(byte[] part, long offset, long length) throws IOException {
                for (int attempt = 1; ; attempt++) {
                    try {
                        return content.read(part, offset, length);
                    } catch (TskCoreException e) {
                        if (attempt == ATTEMPTS) {
                            throw new IOException(content.getName() + " could not be read: " + e.getMessage(), e);
                        }
                        if (content instanceof AbstractFile file) {
                            file.close();
                        }
                    }
                }
            }
        };
    }
}
