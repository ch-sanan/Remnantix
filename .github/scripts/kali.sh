#!/bin/bash
# Tests Remnantix inside a fresh Kali container, the way a user installs it.
#   kali.sh small      installer, unit tests and the four test disks
#   kali.sh linux      installer and the disks of real Linux systems in /disks
#   kali.sh nist       installer and the NIST disk in /nist
set -euo pipefail

if [ "$(id -u)" = 0 ]; then                                     # first part: make a normal user, as on every Kali desktop
    export DEBIAN_FRONTEND=noninteractive
    echo 'Acquire::Retries "5";' > /etc/apt/apt.conf.d/80-retries
    for i in 1 2 3 4 5 6 7 8; do                                # the Kali server cannot always be reached
        if apt-get update -q -o APT::Update::Error-Mode=any > /tmp/prepare.log 2>&1; then break; fi
        echo "Kali's server did not answer (try $i)"
        [ $i -lt 8 ] || { tail -30 /tmp/prepare.log; exit 1; }
        sleep 60
    done
    { apt-get install -y -q sudo git procps python3 xvfb x11-utils; } > /tmp/prepare.log 2>&1 || { tail -30 /tmp/prepare.log; exit 1; }
    useradd -m -s /bin/bash tester
    echo 'tester ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/tester
    cp -r /repo /home/tester/Remnantix
    chown -R tester: /home/tester
    exec sudo -u tester -H bash /home/tester/Remnantix/.github/scripts/kali.sh "$@"
fi

cd ~
a=$HOME/autopsy
scripts=$HOME/Remnantix/.github/scripts
grep PRETTY_NAME /etc/os-release
fail() { echo "FAILED: $*"; echo "**FAILED: $***" >> /out/0.md; exit 1; }
seconds() { date +%s; }

t=$(seconds)
bash Remnantix/kali/install.sh > install.log 2>&1 || { tail -60 install.log; fail "the installer stopped"; }
echo "installer finished after $(( $(seconds) - t )) s"
echo "- Installer: finished after $(( $(seconds) - t )) s" >> /out/0.md
[ ! -e ~/.cache/remnantix-install ] || fail "the download was not removed"
[ -f ~/.local/share/applications/remnantix-autopsy.desktop ] || fail "no menu entry"
t=$(seconds)
bash Remnantix/kali/install.sh > again.txt || fail "the second run stopped"
[ $(( $(seconds) - t )) -lt 30 ] || fail "the second run did everything again"

echo "== other kinds of disk images"
sudo apt-get install -y -q ewf-tools qemu-utils > images.log 2>&1 || { tail -20 images.log; fail "test programs"; }
raw=Remnantix/test_disks/linux_attacked.img
ewfacquire -u -q -t small $raw > ewf.log 2>&1 || { tail -5 ewf.log; fail "no E01 made"; }
qemu-img convert -f raw -O vpc $raw small.vhd
qemu-img convert -f raw -O vmdk $raw small.vmdk
for f in $raw small.E01 small.vhd small.vmdk; do
    LD_LIBRARY_PATH=$a/lib fsstat "$f" > fs.txt 2>&1 && grep -q Ext4 fs.txt && echo "$f opens" || fail "$f does not open"
done

Xvfb :7 -screen 0 1400x900x24 > /dev/null 2>&1 &
export DISPLAY=:7
sleep 1

echo "::group::First start, as from the menu"
(timeout -k 5 75 $a/bin/autopsy --nosplash > start.log 2>&1 || true) &
sleep 65
xwininfo -root -tree | grep '"' | cut -c1-150 || true
wait %2 || true
grep -hE 'SEVERE' ~/.autopsy/dev/var/log/*.log* 2> /dev/null | cut -c1-200 | sort | uniq -c | head -20 || true
echo "::endgroup::"

ingest() {      # name, disk, seconds
    local t=$(seconds)
    timeout -k 10 "$3" $a/bin/autopsy --nosplash --createCase --caseName="$1" --caseBaseDir="$HOME/cases" --addDataSource --dataSourcePath="$2" --runIngest \
        > "$1.log" 2>&1 || { echo "Autopsy ended with $?"; tail -40 "$1.log"; ls hs_err* 2> /dev/null && head -120 hs_err* | cut -c1-220; }
    echo "$1: Autopsy needed $(( $(seconds) - t )) s"
}
mkdir -p cases

if [ "$1" = small ]; then
    echo "::group::Unit tests"
    (cd Remnantix && LD_LIBRARY_PATH=$a/lib /usr/lib/jvm/java-21-openjdk-amd64/bin/java -Dautopsy="$a" Build.java test) || fail "unit tests"
    cmp Remnantix/dist/remnantix-*.nbm Remnantix/remnantix-*.nbm && echo "the plug-in file is exactly the one built from this source" || fail "the plug-in file is not built from this source"
    echo "::endgroup::"
    echo "- Unit tests: passed" >> /out/0.md
    for d in windows_clean:0 windows_attacked:100 linux_clean:0 linux_attacked:100; do
        ingest "${d%:*}" "$HOME/Remnantix/test_disks/${d%:*}.img" 600
        python3 "$scripts/results.py" "$(ls -d cases/"${d%:*}"_*)" --score "${d#*:}" --expected "$scripts/../expected/${d%:*}.txt" --summary /out/1.md || fail "${d%:*}"
    done
    ingest e01 "$HOME/small.E01" 600                            # the same disk as an .E01 image gives the same results
    python3 "$scripts/results.py" "$(ls -d cases/e01_*)" --score 100 --expected "$scripts/../expected/linux_attacked.txt" --summary /out/1.md || fail "E01"
elif [ "$1" = linux ]; then
    bad=
    while read -r name score rules; do
        ingest "$name" "/disks/$name.raw" 900
        [ "$score" = - ] && score= || score="--score $score"
        python3 "$scripts/results.py" "$(ls -d cases/"$name"_*)" --all $score --rules "$rules" --summary /out/1.md || bad="$bad $name"
    done < /disks/list
    [ -z "$bad" ] || fail "wrong results:$bad"
else
    f=~/.autopsy/dev/config/ModuleConfig/IngestSettings/CommandLineModeContext.properties
    all=$(sed -n 's/^.*abled_Ingest_Modules=//p' "$f" | paste -sd, | sed 's/, */\n/g' | grep -vxE 'Remnantix|Recent Activity' | paste -sd, | sed 's/,/, /g')
    printf 'Disabled_Ingest_Modules=%s\nEnabled_Ingest_Modules=Recent Activity, Remnantix\n' "$all" > "$f"
    ingest nist /nist/cfreds_2015_data_leakage_pc.E01 12000
    python3 "$scripts/results.py" "$(ls -d cases/nist_*)" --all --summary /out/1.md || fail "nist"
fi
echo "ALL TESTS PASSED" | tee -a /out/0.md
