package org.remnantix.core;

/** Every check, with the ATT&CK technique it points to and how to confirm it by hand. */
public enum Rule {

    // ---- file dates and the NTFS change journal
    NTFS_CREATED_BACKDATED("Visible creation date is older than the kernel's record", Technique.TIMES,
            "Compare the $STANDARD_INFORMATION and $FILE_NAME times of this MFT record with a second tool."),
    NTFS_CHANGED_BEFORE_BIRTH("All visible dates are older than the file's birth", Technique.TIMES,
            "Compare both sets of times of this MFT record with a second tool."),
    NTFS_FUTURE("Time set by the kernel lies in the future", Technique.CLOCK,
            "Check when the disk was acquired and whether the PC's clock was right."),
    USN_TIMESTAMP_REWOUND("The change journal contradicts the file's date", Technique.TIMES,
            "Look up this MFT record in $UsnJrnl:$J and compare the times."),
    USN_CLOCK_ROLLBACK("Change journal shows the clock moving backwards", Technique.CLOCK,
            "Look for Kernel-General event 1 in the System log around this time."),
    USN_SECURE_WIPE("File was securely wiped", Technique.WIPING,
            "Look up this MFT record in $UsnJrnl:$J: the renames are listed one after another."),
    USN_JOURNAL_MISSING("NTFS change journal is missing", Technique.JOURNAL,
            "Check that $Extend/$UsnJrnl is absent; Windows keeps one on its system volume."),
    USN_JOURNAL_RECREATED("NTFS change journal was deleted and started again", Technique.JOURNAL,
            "Read $UsnJrnl:$Max: it holds the journal's creation time and first valid number."),
    NTFS_EVENTLOG_DELETED("Event log file was deleted", Technique.LOG_CLEARING,
            "Try to recover the deleted .evtx file from Autopsy's deleted files."),
    NTFS_PS_HISTORY_DELETED("PowerShell history file was deleted", Technique.HISTORY,
            "Try to recover the deleted ConsoleHost_history.txt from Autopsy's deleted files."),
    NTFS_PREFETCH_CLEARED("Prefetch folder was emptied", Technique.DELETION,
            "Compare with other program-run evidence, such as UserAssist and Amcache."),

    // ---- Windows event logs
    EVTX_MISSING("Main Windows event log is missing", Technique.LOG_CLEARING,
            "Check C:\\Windows\\System32\\winevt\\Logs and the log paths in the registry."),
    EVTX_HEADER_DESTROYED("Event log header is destroyed", Technique.LOG_TAMPERING,
            "Open the file in the hex view: a log starts with 'ElfFile'."),
    EVTX_CHECKSUM("Event log content was altered", Technique.LOG_TAMPERING,
            "Verify the chunk checksums (CRC32) with a second event log parser."),
    EVTX_HIDDEN_RECORD("Event hidden inside another event", Technique.LOG_TAMPERING,
            "Search the raw log for the record signature 2A 2A 00 00 at the given offset."),
    EVTX_RENUMBERED("Events were removed and the rest renumbered", Technique.LOG_TAMPERING,
            "Compare the record number in the record header with EventRecordID in the event's XML."),
    EVTX_RECORD_GAP("Event record numbers are missing", Technique.LOG_TAMPERING,
            "List EventRecordID in order with a second event log parser."),
    EVTX_TAIL_REMOVED("Newest events are missing from the log", Technique.LOG_TAMPERING,
            "Compare the next record number in the file header with the last event."),
    EVTX_TIME_REVERSAL("Event times go backwards", Technique.CLOCK,
            "Look for time-change events (Kernel-General 1, Security 4616) at this point."),
    EVTX_LOG_CLEARED("Event log was cleared", Technique.LOG_CLEARING,
            "Open event 1102 (Security) or 104 (System) in an event log viewer."),
    EVTX_AUDIT_DISABLED("Security auditing was reduced", Technique.LOG_DISABLED,
            "Open event 4719 in the Security log."),
    EVTX_SERVICE_DISABLED("Windows event logging service was disabled", Technique.LOG_DISABLED,
            "Open event 7040 in the System log."),
    EVTX_CLOCK_SET_BACK("System clock was set back", Technique.CLOCK,
            "Open the time-change event and check which process made the change."),
    EVTX_AF_COMMAND("Evidence-destroying command in the event log", Technique.TOOLS,
            "Open the event and read the full command line."),

    // ---- user traces on Windows
    PS_HISTORY_EMPTY("PowerShell history file is empty", Technique.HISTORY,
            "Check the PowerShell event logs for commands of the same user."),
    PS_AF_COMMAND("Evidence-destroying command in PowerShell history", Technique.TOOLS,
            "Open the history file at the given line."),
    TOOL_RUN("Evidence-destroying tool was run", Technique.TOOLS,
            "Check the program's Prefetch file and the files changed at that time."),
    TOOL_TRACE("Evidence-destroying tool was searched for, downloaded or installed", Technique.TOOLS,
            "Open the Autopsy result this finding belongs to."),

    // ---- Linux
    TS_CTIME_BEFORE_BIRTH("Change time is older than the file's creation", Technique.TIMES,
            "Read the inode with istat: the kernel sets both times itself."),
    TS_BEFORE_FS_CREATION("File is older than its own file system", Technique.TIMES,
            "Compare the inode's times with the file system's creation time (fsstat)."),
    LOG_NUL_REGION("Zero-filled region inside a text log", Technique.LINUX_LOGS,
            "Open the log in the hex view at the given offset."),
    LOG_TIME_REVERSAL("Log times go backwards", Technique.LINUX_LOGS,
            "Open the log at the given line."),
    LOG_PERIODIC_GAP("Regular entries are missing from the log", Technique.LINUX_LOGS,
            "Open the log at the given time and compare with other logs."),
    LOG_MTIME_BEFORE_LAST_ENTRY("Log file is older than its own last entry", Technique.TIMES,
            "Compare the file's modified time with its last line."),
    LOG_WRITTEN_AFTER_LAST_ENTRY("Log was written long after its last entry", Technique.LINUX_LOGS,
            "Compare the file's modified time with its last line."),
    LOG_NEWER_THAN_CONTENT("Log file was created after its first entry", Technique.LINUX_LOGS,
            "Compare the file's creation time with its first line."),
    LOGIN_ZEROED_RECORDS("Login history contains erased records", Technique.LOGINS,
            "Read the file with utmpdump: the erased records are empty."),
    LOGIN_PARTIAL_RECORD("Login history was cut at byte level", Technique.LOGINS,
            "The file's size must be a multiple of 384 bytes."),
    LOGIN_TIME_REVERSAL("Login history goes backwards in time", Technique.LOGINS,
            "Read the file with utmpdump and compare the order of the times."),
    LOGIN_MTIME_BEFORE_LAST("Login file is older than its last record", Technique.TIMES,
            "Compare the file's modified time with its last record."),
    LOGIN_FILE_REWRITTEN("Login file was created after its first record", Technique.LOGINS,
            "Compare the file's creation time with its first record."),
    HIST_DEVNULL("Shell history is redirected to nowhere", Technique.HISTORY,
            "Check that the history file is a link to /dev/null."),
    HIST_EMPTY("Shell history file is empty", Technique.HISTORY,
            "Compare with the user's logins in the authentication log."),
    HIST_AF_COMMAND("Evidence-destroying command in shell history", Technique.TOOLS,
            "Open the history file at the given line."),
    AUDIT_SERIAL_GAP("Audit records are missing", Technique.LINUX_LOGS,
            "List the serial numbers in audit.log around the given time."),
    EXT_EDITED("File record was changed behind the back of Linux", Technique.TIMES,
            "Compare the file record with its newest older copy (ext4: debugfs, logdump -i; XFS: xfs_logprint; Btrfs: btrfs inspect-internal dump-tree)."),
    EXT_DATE_SET_BACK("Older copy of the file record shows a later date", Technique.TIMES,
            "Look up the older copies of the file record (ext4: debugfs, logdump -i; XFS: xfs_logprint; Btrfs: btrfs inspect-internal dump-tree)."),
    EXT_LOG_CUT("Log file was longer before", Technique.LINUX_LOGS,
            "Look up the older copies of the file record, then try to recover the text from unallocated space or a snapshot."),
    FS_CLOCK_SET_BACK("File system shows the clock moving backwards", Technique.CLOCK,
            "Compare the commit times of the file system's journal, one after another (ext4: debugfs, logdump -a)."),
    OFFLINE_CHANGE("Disk was opened for writing by another system", Technique.LINUX_LOGS,
            "Read 'Last mounted on' and 'Last mount time' of the file system (dumpe2fs -h)."),
    EXT_JOURNAL_NEW("Journal of the file system was removed and made again", Technique.JOURNAL,
            "Compare the times of inode 8 with 'Filesystem created' (debugfs: stat <8>, dumpe2fs -h)."),
    LOG_DELETED("Login log was deleted and began again", Technique.LINUX_LOGS,
            "Compare the first line of the log with the journal, and look for the old log among the deleted files."),
    JOURNAL_MISSING("System journal is missing", Technique.LINUX_LOGS,
            "Look into /var/log/journal, and among the deleted files, for system.journal."),
    JOURNAL_OLD_REMOVED("Older part of the system journal was removed", Technique.LINUX_LOGS,
            "Look for 'journalctl --vacuum' in histories and jobs, and for deleted .journal files."),
    JOURNAL_GAP("Journal entries are missing", Technique.LINUX_LOGS,
            "Export the journal (journalctl --file=... -o export) and compare the sequence numbers."),
    JOURNAL_ALTERED("Journal entry was altered", Technique.LINUX_LOGS,
            "Run: journalctl --verify --file=..."),
    JOURNAL_HIDDEN("Entries were taken out of the journal's list", Technique.LINUX_LOGS,
            "Search the raw file for the text of the entry; journalctl does not show it."),
    JOURNAL_CLOCK_SET_BACK("Linux clock was set back", Technique.CLOCK,
            "Compare the real time and the time since start of the entries at this point (journalctl -o short-monotonic)."),
    JOURNAL_MTIME_BEFORE_LAST("Journal file is older than its own last entry", Technique.TIMES,
            "Compare the file's modified time with its last entry."),
    JOURNAL_REWRITTEN("Journal file was created after its first entry", Technique.LINUX_LOGS,
            "Compare the file's creation time with its first entry."),
    LOGGER_STOPPED("Linux logging service was stopped", Technique.LINUX_LOG_OFF,
            "Read the journal around this time to see who stopped the service."),
    LOG_LINES_REMOVED("Lines were removed from the log, the journal still has them", Technique.LINUX_LOGS,
            "Search the log for the lines given here, and read them in the journal (journalctl --file=...)."),
    JOURNAL_LINES_REMOVED("Entries are missing from the journal, the log still has them", Technique.LINUX_LOGS,
            "Search the journal for the lines given here (journalctl --file=... --grep=...)."),

    // ---- FAT and exFAT, as on USB sticks
    FAT_ORDER("Creation date does not fit the order in which the files were made", Technique.TIMES,
            "Compare the creation dates of the files before and after it in the folder, and their first clusters (istat)."),
    FAT_FOLDER_DATE("Folder has two different creation dates", Technique.TIMES,
            "Compare the folder's entry with the entry '.' inside the folder in the hex view."),
    FAT_EDITED("Directory entry was changed behind the back of the system", Technique.TIMES,
            "Calculate the checksum of the exFAT entry set and compare it with the stored one."),

    // ---- any disk
    ORDER_BIRTH("Creation date does not fit the order in which Linux made the files", Technique.TIMES,
            "Compare the 'generation' and the creation time of the file with those of its neighbours (btrfs inspect-internal dump-tree)."),
    DOC_NEWER("Document was saved later than its file date says", Technique.TIMES,
            "Compare the saving date inside the document (File > Info) with the modified date of the file."),
    WIPED_NAME("Deleted file has the name a wiping tool leaves", Technique.WIPING,
            "Look at the deleted file's content: a wiped file holds only zeros or random bytes."),

    // ---- cross-check with Autopsy's results
    BLIND_SPOT_ACTIVITY("The computer was in use while the log shows nothing", Technique.LOG_TAMPERING,
            "Compare Autopsy's results for this period with the log.");

    /** Technique names with their MITRE ATT&CK numbers. */
    public enum Technique {
        TIMES("Falsified file dates", "T1070.006"),
        CLOCK("Clock manipulation", "T1070.006"),
        WIPING("Secure deletion", "T1070.004"),
        DELETION("Deleted traces", "T1070.004"),
        JOURNAL("Change journal removed", "T1070"),
        LOG_CLEARING("Event log clearing", "T1070.001"),
        LOG_TAMPERING("Event log tampering", "T1070.001"),
        LOG_DISABLED("Logging switched off", "T1562.002"),
        LINUX_LOG_OFF("Linux logging switched off", "T1562.006"),
        HISTORY("Command history removed", "T1070.003"),
        TOOLS("Evidence-destroying tools", "T1070"),
        LINUX_LOGS("Linux log tampering", "T1070.002"),
        LOGINS("Login record tampering", "T1070.002");

        public final String label;
        public final String mitre;

        Technique(String label, String mitre) {
            this.label = label;
            this.mitre = mitre;
        }
    }

    public final String title;
    public final Technique technique;
    public final String howToCheck;

    Rule(String title, Technique technique, String howToCheck) {
        this.title = title;
        this.technique = technique;
        this.howToCheck = howToCheck;
    }

    public String id() {
        return name().replace('_', '-');
    }

    public static Rule of(String id) {
        try {
            return valueOf(id.replace('-', '_'));
        } catch (IllegalArgumentException e) {
            return null;                                   // written by another version
        }
    }
}
