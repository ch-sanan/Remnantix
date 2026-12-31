#!/bin/bash
# Starts a real Linux system in a virtual machine, uses it, and attacks copies of it with real tools.
#   attack.sh <address of a cloud image> <folder for the disks>
# Everything happens inside the test machine; the disks are thrown away with it.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$2"; cd "$2"
sudo apt-get update -q > /dev/null
sudo apt-get install -y -q qemu-system-x86 qemu-utils cloud-image-utils > /dev/null
sudo chmod 666 /dev/kvm
curl -fsSL --retry 5 -o image.qcow2 "$1"

cat > user-data <<'C'
#cloud-config
users:
  - default
  - name: tester
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL
package_update: true
packages: [rsyslog, openssh-server, cron]
write_files:
  - path: /etc/systemd/system/session.service
    content: |
      [Unit]
      After=network.target ssh.service rsyslog.service
      [Service]
      ExecStart=/bin/bash -c 'head -c 65536 /dev/disk/by-id/virtio-work | tr -d "\\0" > /run/work.sh; bash /run/work.sh > /dev/ttyS1 2>&1; systemctl poweroff'
      [Install]
      WantedBy=multi-user.target
runcmd:
  - systemctl enable session.service
  - systemctl start --no-block session.service
C
echo "instance-id: one" > meta-data
cloud-localds seed.img user-data meta-data

machine() {      # disk, work script
    echo "$(date +%T) $1 starts"
    { cat "$here/use.sh"; cat; } > "$1.work"
    truncate -s 1M "$1.work"
    timeout 1000 qemu-system-x86_64 -enable-kvm -cpu host -smp 1 -m 1024 -display none -serial "file:$1.txt" -serial "file:$1.log" -no-reboot \
        -drive "file=$1.qcow2,if=none,id=d" -device virtio-blk-pci,drive=d,bootindex=1 -drive file=seed.img,format=raw,if=virtio,readonly=on \
        -drive "file=$1.work,format=raw,if=none,id=w,readonly=on" -device virtio-blk-pci,drive=w,serial=work -nic user,model=virtio < /dev/null || { tail -30 "$1.txt"; return 1; }
    tr -d "\r" < "$1.log" | grep -a "^>>" | sed "s/^/$1 /" || true
    grep -aq "^>> finished" "$1.log" || { tail -20 "$1.txt"; echo "== its own messages"; tail -40 "$1.log"; return 1; }
}
copy() { qemu-img create -q -f qcow2 -F qcow2 -b "$1.qcow2" "$2.qcow2"; }

mv image.qcow2 used.qcow2
echo 'setup; visits 40; echo ">> finished"' | machine used
echo 'visits 30; echo ">> finished"' | machine used

for n in dates loglines vacuum clock journalgone; do copy used $n; done
machine dates <<'C' &
visits 10
touch -d '2021-03-04 05:06:07' /usr/bin/ssh /home/tester/notes
: > /var/log/syslog
visits 25
echo ">> finished"
C
machine loglines <<'C' &
visits 25
for i in 1 2 3 4; do as_tester ssh -o BatchMode=yes eve@localhost true; sleep 2; done
visits 5
grep -c eve /var/log/auth.log | sed 's/^/>> lines with eve: /'
sed -i /eve/d /var/log/auth.log
systemctl restart rsyslog
visits 30
echo ">> finished"
C
machine vacuum <<'C' &
visits 25
journalctl --rotate; journalctl --vacuum-time=1s
visits 5
echo ">> finished"
C
machine clock <<'C' &
visits 10
timedatectl set-ntp false; systemctl stop systemd-timesyncd chrony 2> /dev/null; sleep 2
date -s '-2 days'; echo secret > /home/tester/backdated.txt; logger backdated; sleep 5; date -s '+2 days'
visits 10
echo ">> finished"
C
machine journalgone <<'C' &
visits 10
rm -f /var/log/journal/*/*
echo ">> finished"
C

for n in 1 2 3 4 5; do wait -n; done
# The same after the next start: now the journal begins with a start, as it should.
copy journalgone journalgone2
echo 'visits 5; echo ">> finished"' | machine journalgone2

disk() { qemu-img convert -O raw "$1.qcow2" "$2.raw"; }
part() { sudo losetup -f --show -P "$1.raw"; }
root() { for p in "$1"p*; do sudo blkid -o value -s LABEL "$p" 2> /dev/null | grep -qxE 'cloudimg-rootfs|root' && echo "$p" && return; done; sudo fdisk -l "$1" >&2; echo "$1p1"; }
for n in used dates loglines vacuum clock journalgone journalgone2; do disk $n $n; done
cp --sparse=always used.raw debugfs.raw
cp --sparse=always used.raw journaledit.raw

# The skilled attacker: all dates of a file agree with each other, and no command is left in any history.
l=$(part debugfs); r=$(root "$l")
for f in mtime ctime atime crtime; do echo "set_inode_field /home/tester/notes $f 20210304050607"; done | sudo debugfs -w -f - "$r"
sudo debugfs -R 'stat /home/tester/notes' "$r" | head -12
sudo losetup -d "$l"

# One word in the journal, changed without changing its length.
l=$(part journaledit); r=$(root "$l")
mkdir -p mnt; sudo mount "$r" mnt
sudo python3 - <<'P'
import glob
for name in glob.glob("mnt/var/log/journal/*/system*.journal"):
    data = open(name, "rb").read()
    at = data.find(b"MESSAGE=Accepted publickey for tester")
    if at > 0:
        with open(name, "r+b") as f:
            f.seek(at + 31)
            f.write(b"nobody")
        print("changed", name, data[at:at + 60])
        break
else:
    raise SystemExit("nothing to change")
P
sudo umount mnt; sudo losetup -d "$l"
sudo chown "$(id -u)" ./*.raw

cat > list <<'C'
used 0
dates - EXT-DATE-SET-BACK,EXT-LOG-CUT
loglines - LOG-LINES-REMOVED
vacuum - JOURNAL-OLD-REMOVED
clock - JOURNAL-CLOCK-SET-BACK
journalgone - JOURNAL-OLD-REMOVED
journalgone2 - JOURNAL-OLD-REMOVED
debugfs - EXT-EDITED
journaledit - JOURNAL-ALTERED
C
rm -f ./*.qcow2; chmod a+r ./*; ls -lsh ./*.raw
