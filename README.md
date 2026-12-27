<p align="center">
  <img src="docs/banner.gif" width="100%" alt="Remnantix banner: scattered characters form the name, then three checks of windows_attacked.img appear (file dates set back, event logs cleared, shadow copies deleted) with a tamper score of 100 out of 100">
</p>

# Remnantix 3.0.2 for Autopsy

Autopsy shows what is on a disk. Remnantix checks whether you can trust it.

It is an extension for Autopsy, written only in Java. It does not run alone: it uses the files and results Autopsy has already
extracted, and puts its own results back into the same case.

## What it adds to Autopsy

1. **Finds tampering.** It compares records that should agree and reports where they do not: a file's visible dates against the dates
   the Windows kernel wrote, both against the NTFS change journal, event numbers and checksums inside event logs, regular log lines
   that suddenly stop, and so on.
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
4. Tab **Downloaded** > **Add Plugins...** > choose `remnantix-3.0.2.nbm` from the unzipped folder.
5. Click **Install**, then **Next**, accept the licence and click **Install** again.
6. Autopsy warns that the plugin is not signed. That is expected: click **Continue**, then **Finish**. Autopsy restarts.

Nothing else is needed: Autopsy for Windows brings its own Java.

### Kali Linux

`sudo apt install autopsy` gives you Autopsy 2, a different program without extensions. Remnantix needs Autopsy 4.23.1, and that does
not run on Kali without some changes. The script `kali/setup_autopsy_on_kali.sh` makes them:

1. Download `autopsy-4.23.1.zip` from https://github.com/sleuthkit/autopsy/releases
2. Run this as a normal user, in the folder of this README. You need about 5 GB of free space:

   ```
   bash kali/setup_autopsy_on_kali.sh ~/Downloads/autopsy-4.23.1.zip
   ```

   It installs packages from Kali, sets up Autopsy in `~/autopsy`, and builds one library of The Sleuth Kit again, because Kali's own
   waits forever when Autopsy opens a disk. The top of the script says why each step is needed.
   The build tools can also update basic packages of Kali, such as the kernel. If your Kali is a virtual machine, take a snapshot first.
3. Start Autopsy with `~/autopsy/bin/autopsy --nosplash` and install Remnantix as in steps 3 to 6 for Windows.
4. When you add a data source, **untick `Android Analyzer (aLEAPP)`, `iOS Analyzer (iLEAPP)` and `YARA Analyzer`**. They work only on
   Windows, and Autopsy starts no analysis at all while one of them is ticked.

On Kali, Autopsy's own **Recent Activity** cannot read what is inside Prefetch files. Remnantix still finds destroying tools by the
names of these files, but programs that only Recent Activity would list can be missing in **Activity While Evidence Was Missing**.

### Update or remove

To update from an older version, repeat steps 3 to 6 for Windows with the new file; nothing has to be removed first.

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
| NTFS change journal | dates set back after the file was finished (from one second later on), files wiped with SDelete (with their old names), clock set back, journal deleted |
| Deleted traces | event logs, PowerShell history or Prefetch files removed |
| Windows event logs | cleared, missing or overwritten logs, missing, hidden or renumbered events, broken checksums, newest events removed, logging switched off |
| Commands and tools | commands and programs that destroy or falsify evidence, in event logs, PowerShell history, Prefetch and Autopsy's results |
| Linux (ext4) | impossible file dates, zeroed regions, missing regular lines, times that go back, erased login records, gaps in audit.log, shell history switched off |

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

## Limits

- Tested with Autopsy 4.23.1 on Windows 11 and Kali Linux 2026.4, with test disks I made and one small disk that Windows 11 itself
  formatted and filled. Both systems gave the same results. Not tested on a whole system disk or a real criminal case.
- Checks NTFS and ext4. XFS, Btrfs, APFS and FAT dates, the systemd journal and old `.evt` logs are not checked.
- The change journal usually reaches back only days or weeks.
- A careful attacker who changes all records in a matching way will not be found.
- Confirm important findings by hand. Each one says how.

## Build it yourself

Nothing else is needed: Autopsy brings its own Java. In this folder run

```
"C:\Program Files\Autopsy-4.23.1\jre\bin\java.exe" Build.java
"C:\Program Files\Autopsy-4.23.1\jre\bin\java.exe" Build.java test
```

The first line builds `dist\remnantix-3.0.2.nbm`, the second also runs the tests. Close Autopsy before running the tests. On Kali:

```
LD_LIBRARY_PATH=~/autopsy/lib /usr/lib/jvm/java-21-openjdk-amd64/bin/java -Dautopsy=$HOME/autopsy Build.java test
```

| Folder in `src\main\java\org\remnantix` | Job |
|---|---|
| `core` | rules, findings, blind periods, score |
| `parse` | readers for the MFT, change journal, event logs, text logs and commands |
| `detect` | the checks |
| `store` | saves results in the case, writes the report and the tab |
| `autopsy` | connects everything to Autopsy |

## Author

Sanan Chaudhary

## Licence

MIT, see [LICENSE](LICENSE).
