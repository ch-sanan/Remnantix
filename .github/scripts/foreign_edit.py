#!/usr/bin/env python3
"""Forges a file's creation date on a FAT32 or exFAT image, the way an attacker with a hex editor would, to test Remnantix.

    foreign_edit.py <image> fat|exfat <name> order|edit [year]

FAT and exFAT keep each date only once, so there is nothing to compare a forged date with directly. The only trace left is
the order in which the files were written. This tool sets one file's creation date back to the given year (default 2001):

  order  on exFAT the entry's checksum is recomputed, so the forgery is clean and only the write order gives it away.
  edit   the checksum is left wrong, as a careless hex edit leaves it. On FAT there is no such checksum, so edit == order.
"""
import struct
import sys

img, fs, name, mode = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
year = int(sys.argv[5]) if len(sys.argv) > 5 else 2001

f = open(img, "r+b")


def u16(b, at):
    return struct.unpack_from("<H", b, at)[0]


def u32(b, at):
    return struct.unpack_from("<I", b, at)[0]


def read(off, n):
    f.seek(off)
    return f.read(n)


DOS_DATE = (year - 1980) << 9 | 1 << 5 | 1       # the chosen year, 1 January
DOS_TIME = 0                                      # 00:00:00


def chain(fat_off, width, start, cluster_to_off, cluster_size, end):
    """The byte ranges of a directory, following its cluster chain."""
    out = []
    c = start
    seen = set()
    while 2 <= c < end and c not in seen and len(out) < 4096:
        seen.add(c)
        out.append(cluster_to_off(c))
        nxt = u32(read(fat_off + c * 4, 4), 0) & width
        c = nxt
    return out, cluster_size


boot = read(0, 512)
patched = False

if fs == "exfat":
    sector = 1 << boot[108]
    spc = 1 << boot[109]
    cluster_size = sector * spc
    fat_off = u32(boot, 80) * sector
    heap = u32(boot, 88) * sector
    root = u32(boot, 96)
    count = u32(boot, 92)

    def cto(c):
        return heap + (c - 2) * cluster_size

    offsets, step = chain(fat_off, 0xFFFFFFFF, root, cto, cluster_size, count + 2)
    data = bytearray()
    places = []
    for off in offsets:
        data += read(off, step)
        for s in range(0, step, 32):
            places.append(off + s)

    i = 0
    while i + 32 <= len(data):
        if data[i] != 0x85:                      # 0x85: file entry in use
            i += 32
            continue
        more = data[i + 1]
        length = (more + 1) * 32
        if i + length > len(data):
            break
        got = ""
        for k in range(2, more + 1):
            if data[i + k * 32] == 0xC1:          # 0xC1: file-name entry
                got += data[i + k * 32 + 2:i + k * 32 + 32].decode("utf-16-le")
        got = got[:data[i + 35]]
        if got == name:
            struct.pack_into("<H", data, i + 8, DOS_TIME)    # create time
            struct.pack_into("<H", data, i + 10, DOS_DATE)   # create date
            data[i + 20] = 0                                  # create 10 ms
            if mode == "order":
                s = 0
                for k in range(length):
                    if k not in (2, 3):
                        s = (((s & 1) << 15) + (s >> 1) + data[i + k]) & 0xFFFF
                struct.pack_into("<H", data, i + 2, s)
            # Write back every 32-byte slot of this set (the set can span clusters).
            for k in range(more + 1):
                f.seek(places[i // 32 + k])
                f.write(data[i + k * 32:i + k * 32 + 32])
            patched = True
            break
        i += length
else:
    bps = u16(boot, 11)
    spc = boot[13]
    reserved = u16(boot, 14)
    fats = boot[16]
    fat_size = u32(boot, 36)
    root = u32(boot, 44)
    data_start = reserved + fats * fat_size
    fat_off = reserved * bps
    cluster_size = bps * spc

    def cto(c):
        return (data_start + (c - 2) * spc) * bps

    offsets, step = chain(fat_off, 0x0FFFFFFF, root, cto, cluster_size, 0x0FFFFFF7)
    short = (name.split(".")[0].upper().ljust(8)[:8] + (name.split(".")[1].upper() if "." in name else "").ljust(3)[:3]).encode()
    for off in offsets:
        d = bytearray(read(off, step))
        for s in range(0, step, 32):
            if d[s] in (0, 0xE5) or d[s + 11] == 0x0F:        # empty, deleted, or a long-name part
                continue
            if bytes(d[s:s + 11]) == short:
                struct.pack_into("<H", d, s + 14, DOS_TIME)   # create time
                struct.pack_into("<H", d, s + 16, DOS_DATE)   # create date
                d[s + 13] = 0                                 # create 10 ms
                f.seek(off + s)
                f.write(d[s:s + 32])
                patched = True
                break
        if patched:
            break

f.close()
if not patched:
    sys.exit("foreign_edit.py: did not find " + name)
print("forged creation date of", name, "->", year, "(" + mode + ")")
