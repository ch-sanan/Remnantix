#!/bin/bash
# Makes Autopsy on Kali open .E01 images again. install.sh and setup_autopsy_on_kali.sh run this for you.
#
#   bash repair_e01.sh [folder of Autopsy]        default: ~/autopsy
#
# Why it is needed (Kali Rolling, December 2026): Kali's libraries for disk images (libewf, libvhdi, libvmdk, libbfio)
# contain functions with the same names but of different age. When an .E01 image is closed, libewf calls such a function
# in libbfio by mistake, and the whole program crashes, even Kali's own fsstat. The copies made here carry a mark
# (DF_SYMBOLIC) that tells Linux to use the functions of the same library first. Kali's own files are not changed.
set -euo pipefail

target=${1:-$HOME/autopsy}
from=/usr/lib/x86_64-linux-gnu
[ -f "$target/etc/autopsy.conf" ] || { echo "no Autopsy in $target" >&2; exit 1; }
command -v python3 > /dev/null || sudo apt-get install -y -q python3
mkdir -p "$target/lib"
python3 -I - "$from" "$target/lib" << 'END'
import os, struct, sys

NULL, FLAGS, SYMBOLIC, DYNAMIC = 0, 30, 2, 2
for name in ("libewf.so.2", "libvhdi.so.1", "libvmdk.so.1", "libbfio.so.1"):
    source = os.path.join(sys.argv[1], name)
    if not os.path.exists(source):
        continue
    with open(source, "rb") as f:
        b = bytearray(f.read())
    if b[:6] != b"\x7fELF\x02\x01" or b"libbfio_handle_free" not in b:
        continue
    table, = struct.unpack_from("<Q", b, 32)
    size, count = struct.unpack_from("<HH", b, 54)
    for i in range(count):
        kind, _, at, _, _, length = struct.unpack_from("<IIQQQQ", b, table + i * size)
        if kind != DYNAMIC:
            continue
        tags = [struct.unpack_from("<QQ", b, at + k) for k in range(0, length, 16)]
        there = [k for k, t in enumerate(tags) if t[0] == FLAGS]
        free = [k for k, t in enumerate(tags) if t[0] == NULL]
        if not there and len(free) < 2:
            sys.exit(name + " has no room for the mark")
        k = there[0] if there else free[0]
        struct.pack_into("<QQ", b, at + k * 16, FLAGS, (tags[k][1] if there else 0) | SYMBOLIC)
        new = os.path.join(sys.argv[2], name)
        with open(new + ".new", "wb") as f:
            f.write(b)
        os.replace(new + ".new", new)
        print("repaired copy of", name)
END
# Autopsy's start script reads this file as shell commands.
grep -q '^export LD_LIBRARY_PATH=' "$target/etc/autopsy.conf" \
    || printf '\n# Libraries made for this Autopsy, see the folder kali of Remnantix\nexport LD_LIBRARY_PATH="%s/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"\n' "$target" >> "$target/etc/autopsy.conf"
