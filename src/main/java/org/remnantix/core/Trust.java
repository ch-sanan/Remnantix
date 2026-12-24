package org.remnantix.core;

import java.util.EnumMap;
import java.util.Map;

/** Turns findings into one answer: how far can this evidence be trusted? */
public final class Trust {

    /** Findings below this confidence are leads only and do not change the verdict. */
    public static final double COUNTS = 0.4;

    private final Map<Rule.Technique, Double> strongest = new EnumMap<>(Rule.Technique.class);

    public void add(Rule.Technique technique, double confidence) {
        if (confidence >= COUNTS) {
            strongest.merge(technique, Math.min(confidence, 0.99), Math::max);
        }
    }

    /**
     * 0 (nothing found) to 100. The strongest finding of each technique counts once, so many weak findings of
     * one kind cannot pass as independent evidence.
     */
    public int tamperScore() {
        double clean = 1;
        for (double c : strongest.values()) {
            clean *= 1 - c;
        }
        return (int) Math.round(100 * (1 - clean));
    }

    /**
     * @param checked  whether there was anything to examine
     * @param complete whether every part of it could be read
     */
    public String verdict(boolean checked, boolean complete) {
        int s = tamperScore();
        return s >= 85 ? "Tampered: strong signs that evidence was destroyed or falsified"
                : s >= 50 ? "Probably tampered: several signs that evidence was destroyed or falsified"
                : s >= 20 ? "Doubtful: check the findings before relying on this evidence"
                : !checked ? "Not checked: there is nothing here that Remnantix can examine"
                : complete ? "No sign of tampering found" : "No sign of tampering found, but not everything could be checked";
    }

    public static String level(double confidence) {
        return confidence >= 0.85 ? "critical" : confidence >= 0.65 ? "high" : confidence >= COUNTS ? "medium" : "lead";
    }
}
