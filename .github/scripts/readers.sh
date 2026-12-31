#!/bin/bash
# Makes real XFS and Btrfs disks, lets Linux fill them, and checks that Remnantix reads exactly the same as Linux.
#   readers.sh <empty folder> <xfs or btrfs>
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
mkdir -p "$1"; cd "$1"
sudo apt-get update -q > /dev/null
sudo apt-get install -y -q xfsprogs btrfs-progs lvm2 > /dev/null
uname -r; mkfs.xfs -V; mkfs.btrfs --version | head -1

# The readers need only the names of three classes of Autopsy.
mkdir -p stub/org/sleuthkit/datamodel m
echo 'package org.sleuthkit.datamodel; public class TskCoreException extends Exception { }' > stub/org/sleuthkit/datamodel/TskCoreException.java
echo 'package org.sleuthkit.datamodel; public interface Content { long getSize(); String getName(); int read(byte[] b, long offset, long length) throws TskCoreException; }' > stub/org/sleuthkit/datamodel/Content.java
echo 'package org.sleuthkit.datamodel; public abstract class AbstractFile implements Content { public void close() { } }' > stub/org/sleuthkit/datamodel/AbstractFile.java
s=$repo/src/main/java/org/remnantix
javac -nowarn -d classes stub/org/sleuthkit/datamodel/*.java "$s"/core/{ByteSource,Bytes}.java "$s"/parse/{OwnDisk,Xfs,Btrfs,Zstd,Lzo,Lvm,ExtJournal}.java "$repo"/.github/readers/Readers.java

fill() {        # many kinds of files, as on a real computer
    sudo chown "$(id -u)" "$1"
    sudo cp -a /etc "$1"/
    mkdir "$1/bin"; (cd /usr/bin; find . -maxdepth 1 -size -1500k | sort | head -700 | sudo cpio -pdm --quiet "$OLDPWD/$1/bin")
    df -h "$1" | tail -1; python3 - "$1" 2>&1 <<'P' | tail -5
import os, random, sys
r = random.Random(1); d = sys.argv[1] + "/own"; os.mkdir(d); os.chdir(d)
os.mkdir("many")
for i in range(6000):
    open(f"many/file {i} " + "x" * (i % 60), "wb").write(r.randbytes(i % 700))
for i in range(0, 6000, 3):
    os.unlink(f"many/file {i} " + "x" * (i % 60))
open("empty", "w").close()
open("Ünï-中文-😀", "w").write("name")
open("n" * 255, "w").write("long name")
os.symlink("short", "link"); os.symlink("/" + "t/" * 400, "long link")
open("a", "w").write("two names"); os.link("a", "b")
with open("holes", "wb") as f:
    for i in range(300):
        f.seek(i * 1_000_003); f.write(r.randbytes(5000))
with open("big", "wb") as f:
    for i in range(60):
        f.write(b"the same line again and again\n" * 20000 + r.randbytes(500_000))
with open("pieces", "wb") as f, open("pieces2", "wb") as g:        # written in turns, so both are in many pieces
    for i in range(400):
        for x in (f, g):
            x.write(bytes([i % 251]) * 40_000 + r.randbytes(3000)); x.flush(); os.fsync(x.fileno())
with open("big", "r+b") as f:
    f.seek(5_000_000); f.write(b"changed later" * 1000); f.truncate(20_000_001)
os.utime("a", (1e9, 1e9 + 0.25)); os.utime("empty", (-1e8, -1e8 + 0.5))
p = "deep"
for i in range(40):
    p += "/" + "d" * 20; os.makedirs(p)
open(p + "/end", "w").write("deep")
P
}
bad=0
compare() {     # name, device or image, [names of edited files]
    java -Xmx700m -cp classes Readers "$2" "$1.txt" || { bad=1; echo "FAILED: $1"; return; }
    # Read as root, as Remnantix does from the raw disk, so root-only files (/etc/.pwd.lock, shadow) are compared too.
    sudo python3 "$here/readers.py" m "$1.txt" --edited "${3:-}" || { bad=1; echo "FAILED: $1"; }
}
disk() {        # name, program that makes the file system, options for mounting
    echo "== $1"
    truncate -s 1500M "$1.img"
    $2 "$1.img" > "$1.mkfs" 2>&1 || { cat "$1.mkfs"; echo "(not possible with this version)"; return 0; }
    sudo mount -o "loop${3:+,$3}" "$1.img" m
    fill m
    sync; [ -z "${4:-}" ] || $4
    sudo umount m
    sudo mount -o "loop,ro${3:+,$3}" "$1.img" m
    compare "$1" "$1.img"
    sudo umount m
}
snapshots() {
    sudo btrfs -q subvolume create m/home; sudo cp -a m/own/deep m/home/
    # Snapshot /home before the nested subvolume exists. A nested subvolume left inside a snapshot is only a stale link whose
    # date the kernel makes up on the spot, not a date stored on the disk, so there is nothing there for a reader to read.
    sudo btrfs -q subvolume snapshot m/home m/writable; echo y | sudo tee m/writable/more > /dev/null
    sudo btrfs -q subvolume create m/home/inner; echo x | sudo tee m/home/inner/file > /dev/null
}
if [ "$2" = xfs ]; then
disk xfs "mkfs.xfs -f"
rm -f xfs.txt
disk xfs-small "mkfs.xfs -f -b size=1024 -n size=8192 -i size=1024"
rm -f xfs-small.img
disk xfs-old "mkfs.xfs -f -m crc=0"
disk xfs-seconds "mkfs.xfs -f -m bigtime=0,inobtcount=0"
rm -f xfs-old.img xfs-seconds.img
echo "== XFS inside LVM, as Red Hat does it"
truncate -s 1600M lvm.img; l=$(sudo losetup -f --show lvm.img)
sudo pvcreate -q "$l"; sudo vgcreate -q rhel "$l"; sudo lvcreate -q -L 400M -n one rhel; sudo lvcreate -q -L 100M -n two rhel; sudo lvextend -q -L 1200M rhel/one
sudo mkfs.xfs -q -f /dev/rhel/one; sudo mount /dev/rhel/one m; fill m; sudo umount m; sudo mount -o ro /dev/rhel/one m
compare lvm lvm.img
sudo umount m; sudo vgchange -q -an rhel; sudo losetup -d "$l"

echo "== dates changed with xfs_db"
sudo mount -o loop xfs.img m; n=$(stat -c %i m/own/a); c=$(stat -c %i m/own/link); sudo umount m
xfs_db -x -c "inode $n" -c "write -d v3.crtime.sec 1000000000" -c "write -d core.mtime.sec 1000000001" xfs.img | head -4 || true
xfs_db -r -c "inode $n" -c "print core.mtime.sec v3.crtime.sec core.version" xfs.img
sudo mount -o loop,ro,norecovery xfs.img m
compare xfs-edited xfs.img /own/a,/own/b
sudo umount m
else
disk btrfs "mkfs.btrfs -f" "" snapshots
rm -f btrfs.img
disk btrfs-zstd "mkfs.btrfs -f" "compress-force=zstd:1"
disk btrfs-zlib "mkfs.btrfs -f -m single" "compress-force=zlib"
rm -f btrfs-zlib.img
disk btrfs-lzo "mkfs.btrfs -f -n 4096" "compress-force=lzo"
rm -f btrfs-lzo.img
fi
[ $bad = 0 ] && echo "ALL DISKS ARE READ CORRECTLY"
