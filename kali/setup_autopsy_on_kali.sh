#!/bin/bash
# Sets up Autopsy 4.23.1 on Kali Linux, so that Remnantix can be installed in it. install.sh runs this for you.
# To run it alone:
#
#   bash setup_autopsy_on_kali.sh autopsy-4.23.1.zip [target folder]        default target: ~/autopsy
#
# Get autopsy-4.23.1.zip from https://github.com/sleuthkit/autopsy/releases first. Run this as a normal user;
# it asks for sudo only to install packages from Kali's own servers.
#
# Why it is needed (Kali Rolling, December 2026):
#   1. PhotoRec is no longer part of the package testdisk, so Autopsy's own setup script stops.
#   2. Kali's Java file of The Sleuth Kit needs Java 25, Autopsy does not run with that. The file that comes with
#      Autopsy is the same version, it only lacks the Linux library.
#   3. Kali's Sleuth Kit library waits forever when it checks a disk for LVM. It is built again without LVM.
#   4. Autopsy crashes when it opens an .E01 image, see repair_e01.sh.
set -euo pipefail

here=$(dirname "$(realpath "$0")")
TSK=4.15.0
zip=${1:-}
target=${2:-$HOME/autopsy}
say() { printf '\n== %s\n' "$*"; }
stop() { printf '\nSTOPPED: %s\n' "$*" >&2; exit 1; }

[ -f "$zip" ] || stop "give the file autopsy-4.23.1.zip as the first argument"
[ "$(id -u)" -ne 0 ] || stop "run this as a normal user, not with sudo"
[ "$(uname -m)" = x86_64 ] || stop "only 64-bit PCs (x86_64) are supported"
[ ! -e "$target" ] || stop "$target exists already; choose another folder"
free=$(df -Pm "$(dirname "$target")" | awk 'NR==2 {print $4}')
[ "$free" -gt 5000 ] || stop "at least 5 GB of free disk space are needed, there are $free MB"
zip=$(realpath "$zip")
mkdir -p "$target"
target=$(realpath "$target")
work=$(mktemp -d "$target.setup-XXXX")          # not in /tmp: on Kali that is memory, and Autopsy is too big for it
finished=no
trap 'rm -rf "$work"; [ $finished = yes ] || { rm -rf "$target"; printf "\nNot finished, nothing is left in %s. You can try again.\n" "$target" >&2; }' EXIT

say "Installing packages from Kali"
sudo apt-get update -q -o Acquire::Retries=5
sudo apt-get install -y -q -o Acquire::Retries=5 openjdk-21-jdk testdisk photorec libsleuthkit-java libsleuthkit-jni sleuthkit unzip
java=$(dirname "$(dirname "$(realpath /usr/lib/jvm/java-1.21.0-openjdk-amd64/bin/java)")")
kali=/usr/share/java/sleuthkit-$TSK.jar
[ -f "$kali" ] || stop "Kali now has another version of The Sleuth Kit, Autopsy 4.23.1 needs $TSK"

say "Unpacking Autopsy to $target"
unzip -q "$zip" -d "$work/zip"
top=$(find "$work/zip" -maxdepth 2 -name unix_setup.sh -printf '%h\n' | head -1)
[ -n "$top" ] || stop "$zip is not the Autopsy zip"
rmdir "$target"
mv "$top" "$target"
chmod +x "$target/bin/autopsy"
rm -rf "$work/zip"
jar=$target/autopsy/modules/ext/sleuthkit-$TSK.jar
[ -f "$jar" ] || stop "this Autopsy does not use The Sleuth Kit $TSK"
cp "$jar" "$work/original.jar"

say "Running Autopsy's own setup"
bash "$target/unix_setup.sh" -j "$java"

say "Adding the Linux library to Autopsy's Sleuth Kit file"
cp "$work/original.jar" "$jar"
(cd "$work" && "$java/bin/jar" xf "$kali" NATIVELIBS/amd64/linux/libtsk_jni.so && "$java/bin/jar" uf "$jar" NATIVELIBS/amd64/linux/libtsk_jni.so)

say "Checking whether Kali's Sleuth Kit can open a disk"
head -c 4194304 /dev/zero > "$work/empty.img"
works() { timeout 20 "$@" tsk_loaddb -d "$work/test$RANDOM.db" "$work/empty.img" > /dev/null 2>&1; }
if works env; then
    echo "It can. Nothing has to be built."
else
    echo "It cannot, as expected. Building it again without LVM; this takes one to five minutes."
    sudo apt-get install -y -q -o Acquire::Retries=5 --no-install-recommends build-essential dpkg-dev autoconf automake libtool autoconf-archive pkg-config \
        zlib1g-dev libsqlite3-dev libafflib-dev libewf-dev libvhdi-dev libvmdk-dev
    cd "$work"
    # The source comes from Kali too. An own list is used for it, so your package settings stay as they are.
    key=/usr/share/keyrings/kali-archive-keyring.gpg
    [ -f $key ] && signed="[signed-by=$key] " || signed=
    echo "deb-src ${signed}http://http.kali.org/kali kali-rolling main" > src.list
    mkdir -p lists/partial cache/archives/partial
    own=(-q -o Acquire::Retries=5 -o "Dir::Etc::sourcelist=$work/src.list" -o Dir::Etc::sourceparts=- -o "Dir::State::lists=$work/lists" -o "Dir::Cache=$work/cache")
    apt-get "${own[@]}" update
    apt-get "${own[@]}" source "sleuthkit=$(dpkg-query -W -f '${Version}' sleuthkit)"
    cd "$work"/sleuthkit-"$TSK"*/
    if ! { autoreconf -fi && ./configure --disable-java --without-libvslvm --disable-static CFLAGS=-O2 CXXFLAGS=-O2 \
            && make -j"$(nproc)" -C tsk; } > "$HOME/sleuthkit-build.log" 2>&1; then
        stop "building failed, see $HOME/sleuthkit-build.log"
    fi
    rm -f "$HOME/sleuthkit-build.log"
    mkdir -p "$target/lib"
    cp -L tsk/.libs/libtsk.so.23 "$target/lib/"
    cd "$HOME"
    works env LD_LIBRARY_PATH="$target/lib" || stop "the new library does not work either"
    # Autopsy's start script reads this file as shell commands.
    printf '\n# The Sleuth Kit without LVM, see setup_autopsy_on_kali.sh\nexport LD_LIBRARY_PATH="%s/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"\n' \
        "$target" >> "$target/etc/autopsy.conf"
fi

say "Repairing the opening of .E01 images"
bash "$here/repair_e01.sh" "$target"

touch "$target/.setup_finished"
finished=yes
[ -z "${REMNANTIX_INSTALL:-}" ] || exit 0
say "Finished"
echo "Start Autopsy with:   $target/bin/autopsy --nosplash"
echo "Then install Remnantix as the README says: Tools > Plugins > Downloaded > Add Plugins."
