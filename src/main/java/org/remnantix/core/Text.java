package org.remnantix.core;

import java.time.DateTimeException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;

/** Text for people: dates, durations, and names that come from the suspect. */
public final class Text {

    private static final DateTimeFormatter DATE = DateTimeFormatter.ofPattern("uuuu-MM-dd HH:mm:ss").withZone(ZoneOffset.UTC);

    private Text() {
    }

    /** Seconds since 1970 as "2026-05-28 20:26:40 UTC". */
    public static String date(double seconds) {
        try {
            return DATE.format(Instant.ofEpochSecond((long) Math.floor(seconds))) + " UTC";
        } catch (DateTimeException | ArithmeticException e) {
            return "invalid date";
        }
    }

    /** The opposite of {@link #date}; 0 when the text is no date. */
    public static double seconds(String date) {
        try {
            return Instant.parse(date.replace(" UTC", "Z").replace(' ', 'T')).getEpochSecond();
        } catch (DateTimeException e) {
            return 0;
        }
    }

    /** FILETIME with its full precision, which matters when a tool wrote it. */
    public static String exact(long ticks) {
        if (ticks <= 0) {
            return "not set";
        }
        String d = date(Bytes.unix(ticks));
        return d.endsWith(" UTC") ? d.replace(" UTC", String.format(".%07d UTC", ticks % Bytes.TICKS)) : d;
    }

    public static String duration(double seconds) {
        long s = Math.round(Math.abs(seconds));
        if (s < 120) {
            return s + (s == 1 ? " second" : " seconds");
        }
        if (s < 7200) {
            return s / 60 + " minutes";
        }
        if (s < 172_800) {
            return s / 3600 + " hours";
        }
        return s / 86_400 + " days";
    }

    /**
     * Shows control characters and characters that change the direction of text as codes. File names and log
     * text come from the suspect and could otherwise disguise themselves.
     */
    public static String visible(String text) {
        if (text == null) {
            return "";
        }
        StringBuilder out = null;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            int type = Character.getType(c);
            boolean hidden = type == Character.CONTROL && c != '\n' && c != '\t' || type == Character.FORMAT || c == '\u2028' || c == '\u2029';
            if (hidden && out == null) {
                out = new StringBuilder(text.substring(0, i));
            }
            if (out != null) {
                out.append(hidden ? String.format("\\u%04x", (int) c) : String.valueOf(c));
            }
        }
        return out == null ? text : out.toString();
    }

    public static String html(String text) {
        return visible(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;");
    }

    public static String cut(String text, int length) {
        return text.length() <= length ? text : text.substring(0, length) + "...";
    }
}
