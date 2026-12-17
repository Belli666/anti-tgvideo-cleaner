package io.antitgvideo.cleaner.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Aggregated risk assessment for a single scanned package.
 */
public final class ScanResult {

    public enum Verdict {
        SAFE,
        SUSPICIOUS,
        CONFIRMED_THREAT
    }

    public final String packageName;
    public final String appLabel;
    public final Verdict verdict;
    public final int totalScore;
    public final boolean requiresSafeMode;
    public final boolean accessibilityActive;
    public final boolean deviceAdminActive;
    public final boolean isDefaultSmsApp;
    public final List<DetectionMatch> matches;

    public ScanResult(
            String packageName,
            String appLabel,
            Verdict verdict,
            int totalScore,
            boolean requiresSafeMode,
            boolean accessibilityActive,
            boolean deviceAdminActive,
            boolean isDefaultSmsApp,
            List<DetectionMatch> matches) {
        this.packageName = packageName;
        this.appLabel = appLabel;
        this.verdict = verdict;
        this.totalScore = totalScore;
        this.requiresSafeMode = requiresSafeMode;
        this.accessibilityActive = accessibilityActive;
        this.deviceAdminActive = deviceAdminActive;
        this.isDefaultSmsApp = isDefaultSmsApp;
        this.matches = Collections.unmodifiableList(new ArrayList<>(matches));
    }
}
