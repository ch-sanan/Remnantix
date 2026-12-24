package org.remnantix.parse;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/** Recognises commands and programs whose purpose is destroying or falsifying evidence. */
public final class Commands {

    private record Known(Pattern pattern, String meaning) {
    }

    private static final int MAX_LENGTH = 8192;
    private static final String DELETE = "\\b(?:Remove-Item|del|erase|rm|ri|rd|rmdir|Clear-Content)\\b[^|;\\n]*";
    private static final List<Known> WINDOWS = List.of(
            windows("\\bwevtutil(?:\\.exe)?[\"']?\\s+(?:cl|clear-log)\\b|\\bClear-EventLog\\b|\\bRemove-EventLog\\b"
                    + "|\\bEventLogSession\\b.*\\bClearLog\\b", "clears an event log"),
            windows("\\bwevtutil(?:\\.exe)?[\"']?\\s+(?:sl|set-log)\\b.*/(?:e|enabled):f", "switches an event log off"),
            windows("\\bauditpol(?:\\.exe)?[\"']?\\s.*(?:/clear\\b|/remove\\b|:disable\\b)", "switches security auditing off"),
            windows("\\b(?:Stop-Service|Set-Service|sc(?:\\.exe)?\\s+(?:stop|config)|net\\s+stop)\\b.*\\bEventLog\\b",
                    "stops the event log service"),
            windows("\\bvssadmin(?:\\.exe)?[\"']?\\s+(?:delete\\s+shadows|resize\\s+shadowstorage)\\b|\\bshadowcopy\\s+delete\\b"
                    + "|\\bWin32_ShadowCopy\\b.*\\b(?:Delete|Remove-\\w+)\\b", "deletes shadow copies"),
            windows("\\bwbadmin(?:\\.exe)?[\"']?\\s+delete\\b", "deletes backups"),
            windows("\\bfsutil(?:\\.exe)?[\"']?\\s+usn\\s+deletejournal\\b", "deletes the NTFS change journal"),
            windows("\\bcipher(?:\\.exe)?[\"']?\\s+/w\\b|\\bsdelete(?:64)?(?:\\.exe)?\\b", "wipes data"),
            windows(DELETE + "(?:ConsoleHost_history|PSReadLine)|\\bClear-History\\b|\\bHistorySaveStyle\\s+SaveNothing\\b"
                    + "|\\bRemove-Module\\s+PSReadLine\\b", "removes PowerShell history"),
            windows(DELETE + "(?:\\.evtx|winevt)", "deletes event log files"),
            windows(DELETE + "\\\\Prefetch\\b", "deletes Prefetch files"),
            windows("\\.(?:Creation|LastWrite|LastAccess)Time(?:Utc)?\\s*=(?!=)|\\btimestomp\\b|\\bsetmace\\b"
                    + "|\\bSet-ItemProperty\\b.*\\b(?:Creation|LastWrite|LastAccess)Time\\b"
                    + "|\\bSet(?:Creation|LastWrite|LastAccess)Time(?:Utc)?\\s*\\(", "falsifies file dates"),
            windows("\\bSet-Date\\b", "changes the system clock"));
    private static final List<Known> LINUX = List.of(
            linux("\\bhistory\\s+-[cw]\\b", "clears the shell history"),
            linux("\\bunset\\s+HISTFILE\\b|\\bHISTFILE=/dev/null|\\bHISTSIZE=0\\b|\\bset\\s+\\+o\\s+history\\b",
                    "switches the shell history off"),
            linux("\\bln\\s+-s\\w*\\s+/dev/null\\s+\\S*history", "sends the shell history to nowhere"),
            linux("\\bshred\\b|\\bsrm\\b|\\bwipe\\b|\\bsecure-delete\\b", "wipes data"),
            linux("\\btouch\\s+(?:\\S+\\s+){0,8}-(?:\\w*[dtr]\\b|-date\\b|-reference\\b)", "falsifies file dates"),
            linux("\\bdebugfs\\b.*-w|\\bset_inode_field\\b|\\bxfs_db\\b.*-x", "edits the file system directly"),
            linux("\\bjournalctl\\b.*--(?:vacuum-\\w+|rotate)\\b", "shortens the system journal"),
            linux("\\b(?:rm|truncate|shred)\\b.*?/var/log\\b|>\\s*/var/log/\\S+|\\bsed\\s+-i\\b.*?/var/log\\b", "deletes or edits logs"),
            linux("\\butmpdump\\b", "edits login records"),
            linux("\\b(?:timedatectl\\s+set-time|date\\s+-s|date\\s+--set|hwclock\\s+--set)\\b", "changes the system clock"),
            linux("\\bsystemctl\\s+(?:stop|disable|mask)\\s+(?:rsyslog|syslog|auditd|systemd-journald)", "stops a logging service"),
            linux("\\bauditctl\\s+-(?:D|e\\s*0)\\b", "switches auditing off"),
            linux("\\bchattr\\s+[+-]a\\b.*?/var/log", "changes the write protection of logs"));

    private static final Pattern WIPERS = Pattern.compile(
            "(?:sdelete(?:64)?|n?timestomp|setmace(?:64)?|eventlogedit|eventcleaner|danderspritz|phant0m)(?:\\.exe)?", Pattern.CASE_INSENSITIVE);
    private static final Pattern CLEANERS = Pattern.compile(
            "(?:eraser|bleachbit(?:_console)?|privazer|ccleaner(?:64)?|dban|killdisk)(?:\\.exe)?", Pattern.CASE_INSENSITIVE);
    private static final Pattern TOOL_WORDS = Pattern.compile(
            "\\b(?:sdelete|timestomp\\w*|setmace|bleachbit|privazer|eventlogedit|ccleaner|dban|killdisk|anti.?forensics?)\\b"
            + "|\\b(?:clear|delete|erase|wipe|remove|hide)\\b.{0,30}\\b(?:event logs?|browser history|forensic\\w*|evidence|usn journal|prefetch)\\b"
            + "|\\b(?:change|fake|modify|edit|forge)\\b.{0,30}\\b(?:timestamps?|creation date|date modified|created date)\\b",
            Pattern.CASE_INSENSITIVE);

    private Commands() {
    }

    private static Known windows(String regex, String meaning) {
        return new Known(Pattern.compile(regex, Pattern.CASE_INSENSITIVE), meaning);
    }

    private static Known linux(String regex, String meaning) {
        return new Known(Pattern.compile(regex), meaning);
    }

    private static List<String> match(List<Known> known, String command) {
        String text = command.length() > MAX_LENGTH ? command.substring(0, MAX_LENGTH) : command;
        List<String> out = new ArrayList<>(1);
        for (Known k : known) {
            if (k.pattern.matcher(text).find()) {
                out.add(k.meaning);
            }
        }
        return out;
    }

    /** What the command does to evidence, e.g. "clears an event log"; empty for a normal command. */
    public static List<String> onWindows(String command) {
        return match(WINDOWS, command);
    }

    public static List<String> onLinux(String command) {
        return match(LINUX, command);
    }

    /** 0.65 for a tool made for destroying or falsifying evidence, 0.35 for a common cleaner, 0 otherwise. */
    public static double program(String name) {
        return WIPERS.matcher(name).matches() ? 0.65 : CLEANERS.matcher(name).matches() ? 0.35 : 0;
    }

    /** True when a search, download or installed program is about such tools. */
    public static boolean mentionsTool(String text) {
        return TOOL_WORDS.matcher(text.length() > 1000 ? text.substring(0, 1000) : text).find();
    }
}
