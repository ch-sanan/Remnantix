package org.remnantix.detect;

import java.io.IOException;
import org.remnantix.core.ByteSource;
import org.remnantix.parse.OwnDisk;
import org.sleuthkit.datamodel.AbstractFile;
import org.sleuthkit.datamodel.FileSystem;
import org.sleuthkit.datamodel.TskCoreException;
import org.sleuthkit.datamodel.TskData;

/** A file to check. Autopsy opened its disk, or Remnantix did because Autopsy cannot. */
final class Item {

    /** A disk that Remnantix reads itself, and the files on it that hold logs, histories and settings. */
    static final class Own {
        final OwnDisk disk;
        /** The part of the disk in Autopsy; findings are attached to it. */
        final long id;
        final java.util.List<Item> items = new java.util.ArrayList<>();
        /** Files with impossible dates. */
        final java.util.List<Item> odd = new java.util.ArrayList<>();
        /** When the folders of journals were made. */
        final java.util.Map<String, OwnDisk.Node> folders = new java.util.HashMap<>();

        Own(OwnDisk disk, long id) {
            this.disk = disk;
            this.id = id;
        }
    }

    /** Autopsy's number of the object that findings about this file belong to. */
    final long id;
    /** Autopsy's number of the file system, 0 when the file came without one. */
    final long disk;
    final String folder;
    final String name;
    final long size;
    final double modified;
    final double created;
    final double changed;
    final boolean link;
    final AbstractFile file;
    final Own own;
    final OwnDisk.Node node;

    Item(AbstractFile f) {
        id = f.getId();
        disk = f.getFileSystemObjectId().orElse(0L);
        folder = f.getParentPath();
        name = f.getName();
        size = f.getSize();
        modified = f.getMtime();
        created = f.getCrtime();
        changed = f.getCtime();
        link = f.getMetaType() == TskData.TSK_FS_META_TYPE_ENUM.TSK_FS_META_TYPE_LNK;
        file = f;
        own = null;
        node = null;
    }

    Item(Own own, OwnDisk.Node n) {
        id = own.id;
        disk = own.id;
        folder = n.folder();
        name = n.name();
        size = n.size();
        modified = n.modified();
        created = n.created();
        changed = n.changed();
        link = n.isLink();
        file = null;
        this.own = own;
        node = n;
    }

    String path() {
        return folder + name;
    }

    ByteSource bytes() throws IOException {
        return own == null ? ByteSource.of(file) : own.disk.content(node);
    }

    /** True when the file lies on the disk of the Linux system that wrote it, so that its dates mean something. */
    boolean onLinux(Job job) throws TskCoreException {
        return own != null || disk != 0 && job.db.getContentById(disk) instanceof FileSystem fs && fs.getFsType().name().startsWith("TSK_FS_TYPE_EXT");
    }
}
