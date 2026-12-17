package io.antitgvideo.cleaner.model;

/**
 * Represents a single matched detection indicator with score weight and explanation.
 */
public final class DetectionMatch {
    public final String ruleId;
    public final int weight;
    public final String descriptionRu;

    public DetectionMatch(String ruleId, int weight, String descriptionRu) {
        this.ruleId = ruleId;
        this.weight = weight;
        this.descriptionRu = descriptionRu;
    }
}
