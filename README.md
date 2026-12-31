<p align="center">
  <img src="docs/banner.gif" width="100%" alt="Remnantix banner: scattered characters form the name, then three checks of windows_attacked.img appear (file dates set back, event logs cleared, shadow copies deleted) with a tamper score of 100 out of 100">
</p>

# Remnantix 3.2.0 for Autopsy

Autopsy shows what is on a disk. Remnantix checks whether you can trust it.

It is an extension for Autopsy, written only in Java. It does not run alone: it uses the files and results Autopsy has already
extracted, and puts its own results back into the same case. It even opens XFS and Btrfs disks by itself, which Autopsy cannot.

## What it adds to Autopsy

1. **Finds tampering.** It compares records that should agree and reports where they do not: a file's visible dates against the dates
   the Windows kernel wrote, both against the NTFS change journal, event numbers and checksums inside event logs, regular log lines
   that suddenly stop, the Linux journal against the login log, and so on.
2. **Shows what happened while evidence was missing.** When a log was cleared or cut, Remnantix works out the period that is now
   blind. Then it looks at what the other Autopsy modules found for that period, such as web history or programs, and marks it.
   Whoever cleared the log usually forgot these traces.
3. **Gives one answer per disk:** a tamper score from 0 to 100, with every reason and a way to check it by hand.

## Install

Remnantix works on Windows and on Kali Linux. It needs Autopsy 4.23 (tested with 4.23.1 on Windows 11 and on Kali Linux 2026.4, both
64 bit).

### Windows

1. Download `autopsy-4.23.1-64bit.msi` from https://github.com/sleuthkit/autopsy/releases and install it.
2. Download Remnantix: on its GitHub page click **Code > Download ZIP**, then unzip the file.
3. Start Autopsy and open **Tools > Plugins**. If the welcome window is in front, close it first.
4. Tab **Downloaded** > **Add Plugins...** > choose `remnantix-3.2.0.nbm` from the unzipped folder.
5. Click **Install**, then **Next**, accept the licence and click **Install** again.
6. Autopsy warns that the plugin is not signed. That is expected: click **Continue**, then **Finish**. Autopsy restarts.

Nothing else is needed: Autopsy for Windows brings its own Java.

### Kali Linux

1. Open a terminal and run this line. It asks for your password once:

   ```
   git clone https://github.com/ch-sanan/Remnantix && bash Remnantix/kali/install.sh
   ```

2. Open the Kali menu, type `Autopsy 4` and start **Autopsy 4 with Remnantix**.

That is all. The installer downloads Autopsy 4.23.1 from its official page, compares the checksum, sets it up in `~/autopsy` and adds
Remnantix. It also unticks `Android Analyzer (aLEAPP)`, `iOS Analyzer (iLEAPP)` and `YARA Analyzer`. **Leave these three unticked:**
they work only on Windows, and Autopsy starts no analysis at all while one of them is ticked.

- You need 7 GB of free disk space. About 2 GB are downloaded.
- It stopped, for example because the internet was gone? Run `bash Remnantix/kali/install.sh` again. It goes on where it stopped.
- It installs packages from Kali, and these can also update basic packages such as the kernel. If your Kali is a virtual machine, take a
  snapshot first.
- It also repairs a fault in Kali's own libraries that makes Autopsy crash when it opens an `.E01` image. Kali's files stay as they are;
  Autopsy gets its own copies.
- `sudo apt install autopsy` gives you Autopsy 2, a different program without extensions. It can stay installed.
- You want to do it by hand? `kali/setup_autopsy_on_kali.sh` sets up only Autopsy. Then follow steps 3 to 6 for Windows and untick
  the three modules yourself.

On Kali, Autopsy's own **Recent Activity** cannot read what is inside Prefetch files. Remnantix still finds destroying tools by the
names of these files, but programs that only Recent Activity would list can be missing in **Activity While Evidence Was Missing**.

### Update or remove

To update from an older version, repeat steps 3 to 6 for Windows with the new file; nothing has to be removed first. On Kali run this in
the folder where you installed it from:

```
git -C Remnantix pull && bash Remnantix/kali/install.sh
```

To remove it: **Tools > Plugins > Installed**, tick **Remnantix**, click **Uninstall**. Results already in a case stay there.

## How to use it

This is the same on Windows and on Kali.

1. Add a data source as always. In the list of ingest modules tick **Remnantix** and also **Recent Activity**, because Remnantix uses
   its results.
2. When it is finished, look in the tree under **Analysis Results**:
   - **Evidence Trust**: the score and what was checked
   - **Evidence Tampering**: every finding, with its reason and how to check it
   - **Activity While Evidence Was Missing**: results of other modules that fall into a blind period
3. Click a file and open the tab **Evidence Trust** below: both sets of dates side by side, and the file's history in the change journal.
4. **Generate Report > Evidence Trust (Remnantix)** writes one HTML page with everything.
5. In the **Timeline** the findings appear at the time they really happened. Filter by the text `Remnantix` to see only these.

### Try it first

The folder `test_disks` holds four small disks. The two clean ones must give a score of 0, the two attacked ones 100.

| Disk | What the attacker did |
|---|---|
| `windows_attacked.img` | set back the dates of `evil.exe` and `deep.exe`, wiped `plan.xlsx`, cleared two event logs, took 7 events out of the System log, edited the Application log, deleted shadow copies, switched off auditing |
| `linux_attacked.img` | planted `/usr/bin/backdoor` with old dates, cut lines out of `auth.log` and overwrote a part of it, sent root's shell history to `/dev/null` |

On `windows_attacked.img` also look at **Activity While Evidence Was Missing**: four web pages were visited in the blind periods, one of
them exactly while the System log has its gap.

## What it checks

| Where | Signs |
|---|---|
| NTFS file dates | visible creation date older than the kernel's, all dates older than the file's birth, dates in the future |
| NTFS change journal | dates set back after the file was finished (from one second later on), files wiped with SDelete or Eraser (with their old names), clock set back, journal deleted |
| Deleted traces | event logs, PowerShell history or Prefetch files removed |
| Windows event logs | cleared, missing or overwritten logs, missing, hidden or renumbered events, broken checksums, newest events removed, logging switched off |
| Commands and tools | commands and programs that destroy or falsify evidence, in event logs, PowerShell history, Prefetch and Autopsy's results |
| Linux logs | zeroed regions, missing regular lines, times that go back, erased login records, gaps in audit.log, shell history switched off |
| Linux system journal (systemd) | missing entries (by their running numbers), altered or hidden entries, deleted or shortened journal, clock set back, logging service stopped |
| Login log against the journal | lines removed from `auth.log` or `secure`; Remnantix shows the removed lines from the journal |
| ext4 file dates | impossible dates, dates set back with `touch`, dates changed directly on the disk even if they all agree, logs that were longer before (from older copies in the ext4 journal) |
| XFS and Btrfs file dates | the same as ext4; Remnantix opens these itself, because Autopsy cannot, and reads the file system's own log (XFS) or its older copies (Btrfs) |
| FAT and exFAT file dates | false creation dates, caught by the order the files were written in; on exFAT also entries changed directly, caught by the entry checksum |
| Any file system | names that SDelete and `shred` leave behind |

### Which disks

| File system | What is checked |
|---|---|
| NTFS, ext4, XFS, Btrfs | everything above; Remnantix opens XFS and Btrfs itself, because Autopsy cannot |
| FAT, exFAT | false creation dates, found from the order the files were written in; on exFAT also entries edited directly, caught by the checksum; plus logs, commands and wiped names |
| ReFS, F2FS | nothing: neither Autopsy nor Remnantix can open them |
| Encrypted (BitLocker, LUKS, VeraCrypt) | nothing until you unlock the disk |

When a partition could not be checked, **Evidence Trust** names it and says why, so an unread disk is never shown as clean.

## How sure is a finding?

Every finding has a confidence. Below 40 % it is only a **lead**: it often has a normal cause and does not change the score. Many
findings of the same kind count once.

| Score | Meaning |
|---|---|
| none | Not checked: a disk without NTFS, ext4 or logs, or one Autopsy could not open |
| 0-19 | No sign of tampering found (it also says when a part could not be checked) |
| 20-49 | Doubtful |
| 50-84 | Probably tampered |
| 85-100 | Tampered |

The score measures the signs that were found. It is not a probability, and it does not say who did it. 0 does not prove that nothing
was changed.

## How it was tested

Every test below runs on GitHub, on a fresh Kali Linux, with the real Autopsy. The scripts are in `.github`.

| Disk | Result |
|---|---|
| The four disks in `test_disks` | the same results on Windows and on Kali, also as an `.E01` image |
| A 20 GB Windows 7 disk that NIST made for training ([data leakage case](https://cfreds-archive.nist.gov/data_leakage_case/data-leakage-case.html)) | checked in under two minutes; finds that Eraser and CCleaner were run, and the names of the 7 files and folders Eraser wiped |
| Ubuntu 24.04 and Debian 13, used normally | score 0 |
| Copies of them after 8 attacks: dates set back with `touch`, log emptied, lines cut out of `auth.log`, journal shortened, journal deleted (with and without a restart), clock set back, dates edited with `debugfs`, one word changed in the journal | every attack found |
| Real XFS, Btrfs, FAT32 and exFAT disks, used normally (Autopsy cannot open the first two; Remnantix opens them itself) | score 0 |
| Copies of them after attacks: a file date edited directly with `xfs_db` on XFS, a file planted on Btrfs with the clock turned back, so it looks older than the disk itself, false creation dates on FAT and exFAT, an exFAT entry edited with a hex editor | every attack found |

## Build it yourself

Nothing else is needed: Autopsy brings its own Java. In this folder run

```
"C:\Program Files\Autopsy-4.23.1\jre\bin\java.exe" Build.java
"C:\Program Files\Autopsy-4.23.1\jre\bin\java.exe" Build.java test
```

The first line builds `dist\remnantix-3.2.0.nbm`, the second also runs the tests. Close Autopsy before running the tests. On Kali:

```
LD_LIBRARY_PATH=~/autopsy/lib /usr/lib/jvm/java-21-openjdk-amd64/bin/java -Dautopsy=$HOME/autopsy Build.java test
```

| Folder in `src\main\java\org\remnantix` | Job |
|---|---|
| `core` | rules, findings, blind periods, score |
| `parse` | readers for the MFT, change journal, event logs, text logs, the systemd and ext4 journals, and commands |
| `detect` | the checks |
| `store` | saves results in the case, writes the report and the tab |
| `autopsy` | connects everything to Autopsy |

## Author

Sanan Chaudhary

## Security

How to report a security problem, and how to check the plugin file: see [SECURITY.md](SECURITY.md).

## Licence

MIT, see [LICENSE](LICENSE).
