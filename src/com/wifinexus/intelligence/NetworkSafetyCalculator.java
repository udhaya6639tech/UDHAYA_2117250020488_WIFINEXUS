package com.wifinexus.intelligence;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Locale;

/**
 * Network Safety Percentage Calculator.
 *
 * Strictly enforces:
 *   Network Safety Percentage = 100 - Network Risk Percentage
 *
 * When real telemetry is unavailable (e.g., MySQL offline or zero data sources),
 * reports INSUFFICIENT DATA instead of faking a safe score.
 */
public final class NetworkSafetyCalculator {

    private static final DateTimeFormatter DISPLAY_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    public static final class SafetyReport {
        public final boolean dataAvailable;
        public final double safetyPercentage;
        public final double riskPercentage;
        public final String classification;
        public final String dataConfidence;
        public final boolean hasPreviousScore;
        public final double previousSafetyScore;
        public final double safetyDelta;
        public final String trend;
        public final LocalDateTime lastCalculatedAt;

        public SafetyReport(boolean dataAvailable, double safetyPercentage, double riskPercentage,
                            String classification, String dataConfidence,
                            boolean hasPreviousScore, double previousSafetyScore,
                            double safetyDelta, String trend, LocalDateTime lastCalculatedAt) {
            this.dataAvailable = dataAvailable;
            this.safetyPercentage = safetyPercentage;
            this.riskPercentage = riskPercentage;
            this.classification = classification;
            this.dataConfidence = dataConfidence;
            this.hasPreviousScore = hasPreviousScore;
            this.previousSafetyScore = previousSafetyScore;
            this.safetyDelta = safetyDelta;
            this.trend = trend;
            this.lastCalculatedAt = lastCalculatedAt;
        }

        public String formattedSafety() {
            return dataAvailable ? String.format(Locale.ROOT, "%.1f%%", safetyPercentage) : "INSUFFICIENT DATA";
        }

        public String formattedRisk() {
            return dataAvailable ? String.format(Locale.ROOT, "%.1f%%", riskPercentage) : "INSUFFICIENT DATA";
        }

        public String formattedPreviousSafety() {
            return (dataAvailable && hasPreviousScore)
                    ? String.format(Locale.ROOT, "%.1f%% (%+.1f%%)", previousSafetyScore, safetyDelta)
                    : "First Recorded Baseline";
        }

        public String formattedTimestamp() {
            return lastCalculatedAt != null ? lastCalculatedAt.format(DISPLAY_FMT) : "Never";
        }
    }

    private NetworkSafetyCalculator() {
    }

    /**
     * Calculates the official Network Safety Percentage and compares it against
     * the previous stored reading from MySQL history.
     */
    public static SafetyReport calculate(NetworkRiskEngine.NetworkRiskAssessment assessment,
                                         NetworkSecurityHistory.PreviousReading previousReading) {
        LocalDateTime calcTime = (assessment != null && assessment.calculatedAt != null)
                ? assessment.calculatedAt : LocalDateTime.now();

        if (assessment == null || !assessment.dataAvailable) {
            return new SafetyReport(
                    false,
                    -1.0,
                    -1.0,
                    NetworkRiskEngine.CLASS_INSUFFICIENT,
                    NetworkRiskEngine.CLASS_INSUFFICIENT,
                    false,
                    -1.0,
                    0.0,
                    NetworkRiskEngine.CLASS_INSUFFICIENT,
                    calcTime
            );
        }

        double risk = round1(Math.max(0.0, Math.min(100.0, assessment.riskPercentage)));
        double safety = round1(100.0 - risk);

        boolean hasPrev = previousReading != null && previousReading.safetyPercentage >= 0.0;
        double prevSafety = hasPrev ? round1(previousReading.safetyPercentage) : -1.0;
        double delta = hasPrev ? round1(safety - prevSafety) : 0.0;

        String trend;
        if (!hasPrev) {
            trend = "FIRST READING";
        } else if (delta > 0.4) {
            trend = "IMPROVING";
        } else if (delta < -0.4) {
            trend = "DEGRADING";
        } else {
            trend = "STABLE";
        }

        return new SafetyReport(
                true,
                safety,
                risk,
                assessment.classification,
                assessment.dataConfidence,
                hasPrev,
                prevSafety,
                delta,
                trend,
                calcTime
        );
    }

    private static double round1(double v) {
        return Math.round(v * 10.0) / 10.0;
    }
}
