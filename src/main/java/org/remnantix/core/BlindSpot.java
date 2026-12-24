package org.remnantix.core;

/**
 * A period for which evidence was removed.
 *
 * @param from    start, seconds since 1970
 * @param to      end, seconds since 1970
 * @param source  the log that is silent
 * @param removed true when entries inside the period are known to be gone; false for the day before a log was
 *                cleared, where everything older is gone as well
 */
public record BlindSpot(double from, double to, String source, boolean removed) {

    /** How far before the clearing of a log Remnantix looks for activity. */
    public static final double BEFORE_CLEARING = 86_400;

    public boolean contains(double t) {
        return t >= from && t <= to;
    }
}
