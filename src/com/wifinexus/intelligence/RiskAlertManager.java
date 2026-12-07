package com.wifinexus.intelligence;

import com.wifinexus.access.AccessControlService;
import com.wifinexus.config.AppConfig;
import com.wifinexus.config.AppLogger;
import com.wifinexus.database.SecurityAlertManager;

import java.util.Locale;

/**
 * Risk Threshold Alert Manager.
 *
 * Configurable Risk Percentage Thresholds:
 *   > 20 : LOW RISK ALERT
 *   > 40 : MEDIUM RISK ALERT
 *   > 60 : HIGH RISK ALERT
 *   > 80 : CRITICAL RISK ALERT
 *
 * Deduplicates unchanged risk states so background cycles never flood MySQL,
 * records previous vs. current risk % and contributing factors into
 * `risk_alert_history`, and opens an incident in `security_alerts` for HIGH/CRITICAL
 * escalations.
 */
public final class RiskAlertManager {

    private static volatile int lowThreshold = AppConfig.getInt("risk.alert.low", "WIFINEXUS_RISK_ALERT_LOW", 20);
    private static volatile int mediumThreshold = AppConfig.getInt("risk.alert.medium", "WIFINEXUS_RISK_ALERT_MEDIUM", 40);
    private static volatile int highThreshold = AppConfig.getInt("risk.alert.high", "WIFINEXUS_RISK_ALERT_HIGH", 60);
    private static volatile int criticalThreshold = AppConfig.getInt("risk.alert.critical", "WIFINEXUS_RISK_ALERT_CRITICAL", 80);

    private static volatile String lastAlertedTier = "SAFE";
    private static volatile double lastAlertedRisk = -1.0;

    public static final class AlertEvaluationResult {
        public final boolean triggered;
        public final String severity;
        public final int thresholdCrossed;
        public final String summary;

        public AlertEvaluationResult(boolean triggered, String severity, int thresholdCrossed, String summary) {
            this.triggered = triggered;
            this.severity = severity;
            this.thresholdCrossed = thresholdCrossed;
            this.summary = summary;
        }
    }

    private RiskAlertManager() {
    }

    public static void configureThresholds(int low, int medium, int high, int critical) {
        if (low > 0 && medium > low && high > medium && critical > high && critical <= 100) {
            lowThreshold = low;
            mediumThreshold = medium;
            highThreshold = high;
            criticalThreshold = critical;
        }
    }

    public static int getLowThreshold() { return lowThreshold; }
    public static int getMediumThreshold() { return mediumThreshold; }
    public static int getHighThreshold() { return highThreshold; }
    public static int getCriticalThreshold() { return criticalThreshold; }

    /**
     * Evaluates the current network risk assessment against configured thresholds.
     * Triggers an alert on tier escalation or significant upward jump (>= +5%) while elevated,
     * and suppresses duplicate alerts when the risk condition is unchanged.
     */
    public static synchronized AlertEvaluationResult evaluateAndRecord(
            NetworkRiskEngine.NetworkRiskAssessment assessment,
            Double previousRisk) {

        if (assessment == null || !assessment.dataAvailable) {
            return new AlertEvaluationResult(false, "INSUFFICIENT DATA", 0, "Telemetry unavailable.");
        }

        double currentRisk = assessment.riskPercentage;
        String tier;
        int threshold;

        if (currentRisk > criticalThreshold) {
            tier = "CRITICAL";
            threshold = criticalThreshold;
        } else if (currentRisk > highThreshold) {
            tier = "HIGH";
            threshold = highThreshold;
        } else if (currentRisk > mediumThreshold) {
            tier = "MEDIUM";
            threshold = mediumThreshold;
        } else if (currentRisk > lowThreshold) {
            tier = "LOW";
            threshold = lowThreshold;
        } else {
            lastAlertedTier = "SAFE";
            lastAlertedRisk = currentRisk;
            return new AlertEvaluationResult(false, "SAFE", 0, "Network risk within SAFE threshold.");
        }

        // Deduplicate unchanged condition
        boolean tierChanged = !tier.equals(lastAlertedTier);
        boolean significantJump = lastAlertedRisk >= 0.0 && (currentRisk - lastAlertedRisk) >= 5.0;
        if (!tierChanged && !significantJump) {
            return new AlertEvaluationResult(false, tier, threshold,
                    "Duplicate risk alert suppressed (unchanged tier=" + tier + ", risk=" + currentRisk + "%).");
        }

        StringBuilder contribSummary = new StringBuilder();
        for (NetworkRiskEngine.RiskContributor c : assessment.contributors) {
            if (c.weightedContribution > 0.0) {
                if (contribSummary.length() > 0) contribSummary.append(" | ");
                contribSummary.append(String.format(Locale.ROOT, "%s: +%.1f%% (%s)",
                        c.indicatorName, c.weightedContribution, c.reason));
            }
        }
        String contributorsText = contribSummary.length() > 0
                ? contribSummary.toString()
                : assessment.summaryReason;

        boolean incidentCreated = false;
        if ("HIGH".equals(tier) || "CRITICAL".equals(tier)) {
            String desc = String.format(Locale.ROOT,
                    "Network Risk %s (%.1f%% > %d%% threshold). %s",
                    tier, currentRisk, threshold, contributorsText);
            incidentCreated = SecurityAlertManager.generateAlertIfNotDuplicate(
                    "NETWORK-RISK",
                    tier + " NETWORK RISK",
                    desc.length() > 250 ? desc.substring(0, 250) : desc
            );
            AccessControlService.evaluateAndSyncEsp32State("RiskAlertManager " + tier + " risk (" + currentRisk + "%)");
        }

        NetworkSecurityHistory.saveRiskAlert(
                tier,
                threshold,
                currentRisk,
                previousRisk,
                contributorsText,
                incidentCreated
        );

        lastAlertedTier = tier;
        lastAlertedRisk = currentRisk;

        String msg = String.format(Locale.ROOT,
                "%s RISK ALERT triggered: Risk=%.1f%% (crossed >%d%% threshold, previous=%s)",
                tier, currentRisk, threshold,
                previousRisk != null ? String.format(Locale.ROOT, "%.1f%%", previousRisk) : "N/A");
        AppLogger.security("RISK-ALERT", msg);

        return new AlertEvaluationResult(true, tier, threshold, msg);
    }

    /**
     * Resets in-memory dedup state (useful for unit/integration tests).
     */
    public static synchronized void resetDedupState() {
        lastAlertedTier = "SAFE";
        lastAlertedRisk = -1.0;
    }
}
