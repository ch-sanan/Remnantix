package org.remnantix.core;

import java.util.LinkedHashMap;
import java.util.Map;

/** One sign of tampering, attached to a file of the case (or to the data source). */
public final class Finding {

    public final Rule rule;
    /** Autopsy object the finding belongs to. */
    public final long objectId;
    public final String path;
    public final double confidence;
    public final String explanation;
    public final Map<String, String> evidence = new LinkedHashMap<>();
    private String title;
    private Double time;
    private BlindSpot blindSpot;

    public Finding(Rule rule, long objectId, String path, double confidence, String explanation) {
        this.rule = rule;
        this.objectId = objectId;
        this.path = path;
        this.confidence = confidence;
        this.explanation = explanation;
        this.title = rule.title;
    }

    public Finding title(String text) {
        title = text;
        return this;
    }

    /** When it really happened; Autopsy shows the finding at this point of its timeline. */
    public Finding at(double seconds) {
        time = seconds > 0 && seconds < 253_402_300_800.0 ? seconds : null;
        return this;
    }

    public Finding with(String name, Object value) {
        if (value != null && !String.valueOf(value).isBlank()) {
            evidence.put(name, Text.cut(String.valueOf(value), 2000));
        }
        return this;
    }

    /** The period in which this finding means that evidence is missing. */
    public Finding blind(BlindSpot spot) {
        blindSpot = spot;
        return this;
    }

    public String title() {
        return title;
    }

    public Double time() {
        return time;
    }

    public BlindSpot blindSpot() {
        return blindSpot;
    }

    public String details() {
        StringBuilder b = new StringBuilder();
        evidence.forEach((k, v) -> b.append(b.length() > 0 ? "\n" : "").append(k).append(": ").append(v));
        return b.toString();
    }

    @Override
    public String toString() {
        return rule.id() + " " + confidence + " " + path;
    }
}
