#!/bin/bash
# Installs Autopsy 4.23.1 with Remnantix on Kali Linux, ready to use:
#
#   git clone https://github.com/ch-sanan/Remnantix && bash Remnantix/kali/install.sh
#
# Run it as a normal user. You can run install.sh again at any time: what is already done is skipped, a stopped download goes on
# where it stopped, and Remnantix is updated to the version in this folder.
#
# What it does:
#   1. downloads Autopsy from its official page and compares the checksum
#   2. sets it up in ~/autopsy (setup_autopsy_on_kali.sh, that file says why each step is needed)
#   3. adds Remnantix to Autopsy, with the same files Autopsy writes when you install a plugin by hand
#   4. unticks three modules that work only on Windows; Autopsy starts no analysis while one of them is ticked
#   5. adds "Autopsy 4 with Remnantix" to the menu
set -euo pipefail

version=4.23.1
file=autopsy-$version.zip
url=https://github.com/sleuthkit/autopsy/releases/download/autopsy-$version/$file
sha256=b58cd4c04f42f49823488f05f6a5b43ada470ff7343c2d71dd2e154114d09eae
target=$HOME/autopsy
download=$HOME/.cache/remnantix-install          # only for the Autopsy file, removed at the end
only_windows='Android Analyzer (aLEAPP), iOS Analyzer (iLEAPP), YARA Analyzer'

say() { printf '\n== %s\n' "$*"; }
stop() { printf '\nSTOPPED: %s\n' "$*" >&2; exit 1; }
good() { [ -f "$1" ] && echo "$sha256  $1" | sha256sum -c --status; }

here=$(dirname "$(realpath "$0")")
again="Run this:   bash $here/install.sh"
nbm=$(find "$here/.." -maxdepth 1 -name 'remnantix-*.nbm' | sort -V | tail -1)
[ -n "$nbm" ] || stop "remnantix-*.nbm is missing; download the whole Remnantix folder, not only this script"
[ "$(id -u)" -ne 0 ] || stop "run this as a normal user, not with sudo; it asks for your password itself"
[ "$(uname -m)" = x86_64 ] || stop "only 64-bit PCs (x86_64) are supported"
command -v apt-get > /dev/null || stop "this script is made for Kali Linux"
if pgrep -u "$(id -u)" -f -- '--branding autopsy' > /dev/null; then stop "Autopsy is open. Close it first. $again"; fi

keep= work=
trap '[ -z "$keep" ] || kill "$keep" 2> /dev/null || true; [ -z "$work" ] || rm -rf "$work"' EXIT

if [ -f "$target/.setup_finished" ]; then
    say "Autopsy $version is already set up in $target"
    bash "$here/repair_e01.sh" "$target"
else
    [ ! -e "$target" ] || stop "$target exists already, but not from this installer. Rename that folder first. $again"
    zip=
    for f in "$HOME/Downloads/$file" "$download/$file"; do if good "$f"; then zip=$f; break; fi; done
    need=7000; [ -z "$zip" ] || need=6000
    free=$(df -Pm "$HOME" | awk 'NR==2 {print $4}')
    [ "$free" -ge $need ] || stop "$((need / 1000)) GB of free disk space are needed, there are only $free MB"

    say "Your password is needed once, to install packages from Kali"
    sudo -v || stop "without the password nothing can be installed"
    (while sleep 60; do sudo -n -v || exit; done) > /dev/null 2>&1 &      # so that it does not ask again after the download
    keep=$!

    if [ -z "$zip" ]; then
        command -v curl > /dev/null || { sudo apt-get update -q; sudo apt-get install -y -q curl; }
        say "Downloading Autopsy from its official page (1.2 GB)"
        zip=$download/$file
        mkdir -p "$download"
        curl -fL --retry 5 -C - -o "$zip" "$url" \
            || stop "the download was interrupted. It goes on where it stopped. $again"
        good "$zip" || { rm -f "$zip"; stop "the downloaded file was damaged and is deleted. $again"; }
    fi
    REMNANTIX_INSTALL=yes bash "$here/setup_autopsy_on_kali.sh" "$zip" "$target"
    rm -rf "$download"
fi

say "Adding Remnantix to Autopsy"
# Autopsy's start script finds its settings folder in the same way.
settings=$(set +u; DEFAULT_USERDIR_ROOT=$HOME/.autopsy; DEFAULT_CACHEDIR_ROOT=$HOME/.cache/autopsy
           . "$target/etc/autopsy.conf"; printf '%s' "$default_userdir")
[ -n "$settings" ] || stop "the settings folder of Autopsy was not found"
work=$(mktemp -d)
unzip -q "$nbm" -d "$work"
plugin=$(grep -o 'OpenIDE-Module-Specification-Version="[^"]*"' "$work/Info/info.xml" | cut -d'"' -f2)
mkdir -p "$settings/config/Modules" "$settings/modules" "$settings/update_tracking" "$settings/config/ModuleConfig/IngestSettings"
crc() { gzip -c "$1" | tail -c 8 | od -An -N4 -tu4 | tr -d ' '; }
files=
for f in config/Modules/org-remnantix-autopsy.xml modules/org-remnantix-autopsy.jar; do
    cp "$work/netbeans/$f" "$settings/$f"
    files="$files        <file crc=\"$(crc "$settings/$f")\" name=\"$f\"/>
"
done
cat > "$settings/update_tracking/org-remnantix-autopsy.xml" << END
<?xml version="1.0" encoding="UTF-8" standalone="no"?>
<module codename="org.remnantix.autopsy">
    <module_version install_time="$(date +%s)000" last="true" origin="local" specification_version="$plugin">
$files    </module_version>
</module>
END
touch "$settings/.lastModified"          # tells Autopsy to look for new plugins
echo "Remnantix $plugin"

say "Unticking the modules that work only on Windows"
# One file per window of Autopsy: "Add Data Source", "Run Ingest Modules" and the command line.
for window in casemodule.AddImageWizardIngestConfigPanel ingest.RunIngestModulesDialog CommandLineModeContext; do
    case $window in *.*) window=org.sleuthkit.autopsy.$window ;; esac
    f=$settings/config/ModuleConfig/IngestSettings/$window.properties
    if [ -f "$f" ]; then
        # The user's own choice stays; only the three modules move to the unticked ones.
        awk -v off="$only_windows" '
            function rest(list,   a, i, n, r) {
                n = split(list, a, /, */)
                for (i = 1; i <= n; i++) if (a[i] != "" && !(a[i] in no)) r = r (r == "" ? "" : ", ") a[i]
                return r
            }
            BEGIN { n = split(off, o, /, */); for (i = 1; i <= n; i++) no[o[i]] = 1 }
            /^Enabled_Ingest_Modules=/  { $0 = "Enabled_Ingest_Modules=" rest(substr($0, 24)) }
            /^Disabled_Ingest_Modules=/ { r = rest(substr($0, 25)); $0 = "Disabled_Ingest_Modules=" (r == "" ? "" : r ", ") off; seen = 1 }
            { print }
            END { if (!seen) print "Disabled_Ingest_Modules=" off }' "$f" > "$work/new"
        cat "$work/new" > "$f"
    else
        # Autopsy's own first choice, with Remnantix and without the three.
        cat > "$f" << END
Disabled_Ingest_Modules=Keyword Search, Cyber Triage Malware Scanner, Plaso, $only_windows
Enabled_Ingest_Modules=Central Repository, Data Source Integrity, Virtual Machine Extractor, Extension Mismatch Detector, Hash Lookup, Remnantix, Encryption Detection, GPX Parser, DJI Drone Analyzer, PhotoRec Carver, Picture Analyzer, Embedded File Extractor, Recent Activity, File Type Identification, Email Parser, Interesting Files Identifier, Android Analyzer
END
    fi
done
echo "$only_windows"

say "Adding Autopsy to the menu"
icon=$target/icon.ico
[ -f "$icon" ] || icon=drive-harddisk
mkdir -p "$HOME/.local/share/applications"
cat > "$HOME/.local/share/applications/remnantix-autopsy.desktop" << END
[Desktop Entry]
Type=Application
Name=Autopsy 4 with Remnantix
Comment=Look into a disk and check whether you can trust it
Exec="$target/bin/autopsy" --nosplash
Icon=$icon
Terminal=false
Categories=System;Security;
END

say "Finished"
echo "Open the Kali menu, type   Autopsy 4   and start \"Autopsy 4 with Remnantix\"."
echo "Or in a terminal:   $target/bin/autopsy --nosplash"
echo "To try it, add the disk $(realpath "$here/..")/test_disks/windows_attacked.img: its score must be 100."
