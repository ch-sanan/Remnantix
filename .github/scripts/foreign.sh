#!/bin/bash
# Makes real XFS, Btrfs, FAT32 and exFAT disks, uses them normally, then attacks copies, and leaves the disks for the Kali
# job to score with Autopsy and Remnantix.
#   foreign.sh <empty folder for the disks>
#
# The clean disks must score 0: this shows Remnantix does not cry wolf on a real, untouched disk of each kind. Each attacked
# disk must show the named finding. The attacks are the ones a real person would reach for, and none was used in the other tests:
#   xfs-edited    dates changed straight on the disk with xfs_db, both the same, so only the file system's own log still disagrees
#   btrfs-fakeborn a file planted while the clock was turned back, so its creation date is from before the Btrfs disk was even made
#   exfat-order   a file's creation date forged earlier, checksum fixed, so only the order the files were written in gives it away
#   exfat-hex     the same forgery but with the checksum left wrong, as a careless hex edit leaves it
#   fat32-order   a creation date forged earlier on FAT32, which has no checksum at all, caught only by the write order
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$1
mkdir -p "$out"
sudo apt-get update -q > /dev/null
sudo apt-get install -y -q xfsprogs btrfs-progs dosfstools exfatprogs > /dev/null
uname -r || true
for v in "mkfs.xfs -V" "mkfs.btrfs --version" "mkfs.exfat -V"; do { $v 2>&1 | head -1; } || true; done

work=$(mktemp -d)
trap 'sudo umount "$work/m" 2> /dev/null || true; rm -rf "$work"' EXIT
mkdir -p "$work/m"
: > "$out/list"

# A normal mix of files. Created one after another, so the order they were written in is clear.
fill() {
    sudo chown "$(id -u)" "$1" 2> /dev/null || true           # FAT and exFAT have no owner; that is fine
    sudo cp -a /etc/hostname /etc/os-release /etc/services "$1"/ 2> /dev/null || true
    sudo mkdir -p "$1/own"
    sudo python3 - "$1/own" <<'P'
import os, sys, random
r = random.Random(1); d = sys.argv[1]
for i in range(12):
    open(f"{d}/data{i}.bin", "wb").write(r.randbytes(20000 + i * 1000))
P
    # Eight files written in a clear order, two seconds apart, for the write-order checks.
    for n in one two three four five six seven eight; do
        echo "$n" | sudo tee "$1/$(echo "$n" | tr a-z A-Z).TXT" > /dev/null
        sync
        sleep 2
    done
}

raw() {                 # name: finish the loop file as a raw disk for the list
    sync
    sudo umount "$work/m"
    mv "$work/$1.img" "$out/$1.raw"
}

make() {                # name, mkfs command, size MB, mount options
    rm -f "$work/$1.img"
    truncate -s "${3}M" "$work/$1.img"
    $2 "$work/$1.img" > "$work/$1.mkfs" 2>&1 || { cat "$work/$1.mkfs"; echo "FAILED to make $1"; exit 1; }
    sudo mount -o "loop${4:+,$4}" "$work/$1.img" "$work/m"
    fill "$work/m"
}

# ---- XFS: clean, and dates changed directly on the disk with xfs_db
make xfs-clean "mkfs.xfs -f -q" 512
raw xfs-clean
echo "xfs-clean 0" >> "$out/list"

make xfs-edited "mkfs.xfs -f -q" 512
echo "plant" | sudo tee "$work/m/own/planted" > /dev/null
sync
n=$(stat -c %i "$work/m/own/planted")
sudo umount "$work/m"
# One date set to 2001, both creation and change the same, as a careful attacker would.
xfs_db -x -c "inode $n" -c "write -d v3.crtime.sec 1000000000" -c "write -d core.mtime.sec 1000000000" \
    -c "write -d core.ctime.sec 1000000000" "$work/xfs-edited.img" > /dev/null || true
sudo mount -o loop,ro,norecovery "$work/xfs-edited.img" "$work/m"
raw xfs-edited
echo "xfs-edited - EXT-EDITED" >> "$out/list"

# ---- Btrfs: clean, and a date set back after the file was already written once
make btrfs-clean "mkfs.btrfs -f -q" 512
raw btrfs-clean
echo "btrfs-clean 0" >> "$out/list"

make btrfs-fakeborn "mkfs.btrfs -f -q" 512
nowt=$(date +%s)
sudo timedatectl set-ntp false 2> /dev/null || true
sudo date -s '2001-01-01 00:00:00' > /dev/null     # turn the clock back, so the planted file is born before the disk itself
echo "secret" | sudo tee "$work/m/own/planted" > /dev/null
sudo date -s "@$(( nowt + 5 ))" > /dev/null        # put the clock back to now
sudo timedatectl set-ntp true 2> /dev/null || true
sync; sudo btrfs -q filesystem sync "$work/m"
raw btrfs-fakeborn
echo "btrfs-fakeborn - TS-BEFORE-FS-CREATION" >> "$out/list"

# ---- exFAT: clean, forged date with the checksum fixed, and forged date with the checksum left wrong
make exfat-clean "mkfs.exfat" 256
raw exfat-clean
echo "exfat-clean 0" >> "$out/list"

make exfat-order "mkfs.exfat" 256
raw exfat-order
python3 "$here/foreign_edit.py" "$out/exfat-order.raw" exfat SIX.TXT order
echo "exfat-order - FAT-ORDER" >> "$out/list"

make exfat-hex "mkfs.exfat" 256
raw exfat-hex
python3 "$here/foreign_edit.py" "$out/exfat-hex.raw" exfat SIX.TXT edit
echo "exfat-hex - FAT-EDITED" >> "$out/list"

# ---- FAT32: forged date, caught only by the write order (FAT keeps no checksum of the dates)
make fat32-order "mkfs.vfat -F 32 -n STICK" 256
raw fat32-order
python3 "$here/foreign_edit.py" "$out/fat32-order.raw" fat SIX.TXT order
echo "fat32-order - FAT-ORDER" >> "$out/list"

echo "== disks ready"; cat "$out/list"; ls -la "$out"
