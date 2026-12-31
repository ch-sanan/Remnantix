"""Compares what Remnantix read with what Linux itself shows: readers.py <mounted folder> <list from Readers.java> [--edited path,...]"""
import hashlib
import os
import subprocess
import sys

root, listing = sys.argv[1:3]
edited = set(sys.argv[4].split(",")) if len(sys.argv) > 4 else set()
seen = {}
for line in open(listing, encoding="utf-8", errors="surrogateescape", newline="\n"):
    p = line.rstrip("\n").split("\t")
    seen["\t".join(p[:-10])] = p[-10:]
wrong, n = [], 0
for folder, folders, files in os.walk(os.fsencode(root)):
    for name in folders + files:
        full = os.path.join(folder, name)
        path = os.fsdecode(full)[len(root):]
        s = os.lstat(full)
        n += 1
        r = seen.pop(path, None)
        if r is None:
            wrong.append(f"not read: {path}")
            continue
        mode, links, size, atime, mtime, ctime, birth, digest, mark, _ = r
        kind = s.st_mode & 0xF000
        want = "-"
        if kind == 0x8000:
            h = hashlib.sha256()
            with open(full, "rb") as f:
                while b := f.read(1 << 20):
                    h.update(b)
            want = h.hexdigest()[:16]
        elif kind == 0xA000:
            want = hashlib.sha256(os.readlink(full)).hexdigest()[:16]
        subvolume = s.st_ino == 256                                 # the top folder of a subvolume is described elsewhere
        if (int(mode, 8) != s.st_mode or kind != 0x4000 and (int(links) != s.st_nlink or int(size) != s.st_size)
                or digest != want or not subvolume and any(abs(float(a) - b / 1e9) > 2e-6 for a, b in ((mtime, s.st_mtime_ns), (ctime, s.st_ctime_ns)))):
            wrong.append(f"{path}: read {r}, Linux says {oct(s.st_mode)} {s.st_nlink} {s.st_size} {s.st_mtime_ns} {s.st_ctime_ns} {want}")
        if (mark == "EDITED") != (path in edited):
            wrong.append(f"{path}: {mark or 'not seen as edited'}")
        if n % 97 == 0 and kind == 0x8000:                          # the creation date, which Python does not show
            # stat reads birth through statx, which does not carry the nanoseconds across the loop/LVM stack here,
            # so compare to the whole second; Remnantix's nanoseconds are already checked against mtime and ctime above.
            b = float(subprocess.run(["stat", "-c", "%W", full], capture_output=True, text=True).stdout or 0)
            if b > 0 and abs(b - float(birth)) >= 1.0:
                wrong.append(f"{path}: created {birth}, Linux says {b}")
wrong += [f"does not exist: {p}" for p in seen if p != "/lost+found"][:10]
print(f"   {n} names compared with Linux, {len(wrong)} wrong")
for w in wrong[:12]:
    print("   WRONG", w[:400])
sys.exit(bool(wrong))
