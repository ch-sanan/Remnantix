#!/bin/bash
# Temporary: which of Kali's libraries clash when an .E01 image is opened?
set -uo pipefail
if [ "$(id -u)" = 0 ]; then
    export DEBIAN_FRONTEND=noninteractive
    { apt-get update -q; apt-get install -y -q sudo git procps python3 ewf-tools qemu-utils e2fsprogs gdb binutils; } > /tmp/p.log 2>&1 || tail -20 /tmp/p.log
    useradd -m -s /bin/bash tester; echo 'tester ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/tester
    cp -r /repo /home/tester/Remnantix; chown -R tester: /home/tester
    exec sudo -u tester -H bash /home/tester/Remnantix/.github/scripts/probe.sh
fi
cd ~; bash Remnantix/kali/install.sh > install.log 2>&1 || tail -40 install.log
L=~/autopsy/lib; S=/usr/lib/x86_64-linux-gnu
unzip -q -o ~/autopsy/autopsy/modules/ext/sleuthkit-4.15.0.jar 'NATIVELIBS/amd64/linux/*' -d jni
for f in jni/NATIVELIBS/amd64/linux/libtsk_jni.so $L/libtsk.so.23 $S/libtsk.so.23 $S/libewf.so.2 $S/libvhdi.so.1 $S/libvmdk.so.1 $S/libbfio.so.1; do
    echo "== $f: defines $(nm -D --defined-only $f | grep -c libbfio_) libbfio functions, uses $(nm -D --undefined-only $f | grep -c libbfio_)"
    readelf -d $f | grep -E 'NEEDED|FLAGS|SYMBOLIC' | sed 's/^ *0x[0-9a-f]* */   /'
done
mkdir -p d; head -c 8M /dev/zero > d/raw.img; /usr/sbin/mkfs.ext4 -q d/raw.img
ewfacquire -u -q -t d/ewf d/raw.img > ewf.log 2>&1 || tail -5 ewf.log
qemu-img convert -O vpc d/raw.img d/x.vhd; qemu-img convert -O vmdk d/raw.img d/x.vmdk; ls -l d
try() { for f in d/raw.img d/ewf.E01 d/x.vhd d/x.vmdk; do r=$(timeout 20 env "$@" fsstat $f 2>&1); echo "   $f: exit $? $(echo "$r" | grep -m1 -E 'Ext4|rror|annot')"; done; }
echo "== Kali's own fsstat"; try A=1
echo "== with Autopsy's library"; try LD_LIBRARY_PATH=$L
echo "== where it crashes"
for f in d/ewf.E01 d/x.vhd; do LD_LIBRARY_PATH=$L timeout 60 gdb -batch -ex run -ex bt --args fsstat $f 2>&1 | grep -E '^#|SIG' | cut -c1-200 | head -20; done
echo "== repaired copies: every library uses its own functions first"
cat > symbolic.py <<'P'
import struct, sys
b = bytearray(open(sys.argv[1], "rb").read())
off, size, n = struct.unpack_from("<Q", b, 32)[0], *struct.unpack_from("<HH", b, 54)
for i in range(n):
    kind, _, at, _, _, length = struct.unpack_from("<IIQQQQ", b, off + i * size)
    if kind == 2:
        tags = [struct.unpack_from("<QQ", b, at + k) for k in range(0, length, 16)]
        flags = [k for k, t in enumerate(tags) if t[0] == 30]
        free = [k for k, t in enumerate(tags) if t[0] == 0]
        k = flags[0] if flags else free[0]
        assert flags or len(free) > 1, "no room"
        struct.pack_into("<QQ", b, at + k * 16, 30, (tags[k][1] if flags else 0) | 2)
open(sys.argv[2], "wb").write(b)
P
mkdir -p fix; cp $L/* fix/
for n in libewf.so.2 libvhdi.so.1 libvmdk.so.1 libbfio.so.1; do
    [ "$(nm -D --defined-only $S/$n | grep -c libbfio_)" -gt 0 ] && python3 symbolic.py $S/$n fix/$n && echo "   $n"
done
try LD_LIBRARY_PATH=$PWD/fix
