package com.wifinexus.intelligence;

import com.wifinexus.config.AppLogger;
import com.wifinexus.database.DatabaseConnection;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;

/**
 * Threat Impact Calculator.
 *
 * Calculates how much each real security incident, unauthorized device, or
 * active alert contributes to the overall weighted network risk score, and
 * identifies the top contributing device or threat event.
 */
public final class ThreatImpactCalculator {

    public static final class ThreatImpactItem {
        public final String sourceType;       // e.g., "UNAUTHORIZED DEVICE", "OPEN INCIDENT", "BEHAVIOUR ANOMALY", "SYSTEM HEALTH"
        public final String targetEntity;     // device name / IP / subsystem
        public final String severity;         // CRITICAL, HIGH, MEDIUM, LOW
        public final double estimatedRiskImpact;
        public final String status;
        public final String summary;
        public final String timestamp;

        public ThreatImpactItem(String sourceType, String targetEntity, String severity,
                                double estimatedRiskImpact, String status,
                                String summary, String timestamp) {
            this.sourceType = sourceType;
            this.targetEntity = targetEntity;
            this.severity = severity;
            this.estimatedRiskImpact = estimatedRiskImpact;
            this.status = status;
            this.summary = summary;
            this.timestamp = timestamp;
        }
    }

    public static final class ThreatImpactReport {
        public final ThreatImpactItem topContributor;
        public final List<ThreatImpactItem> items;
        public final String headline;

        public ThreatImpactReport(ThreatImpactItem topContributor,
                                  List<ThreatImpactItem> items,
                                  String headline) {
            this.topContributor = topContributor;
            this.items = Collections.unmodifiableList(items);
            this.headline = headline;
        }
    }

    private ThreatImpactCalculator() {
    }

    public static ThreatImpactReport calculate(
            NetworkRiskEngine.NetworkRiskAssessment assessment,
            List<DeviceRiskEvaluator.DeviceRiskProfile> devices,
            NetworkBehaviourAnalyzer.BehaviourAnalysisReport behaviour) {

        if (assessment == null || !assessment.dataAvailable) {
            return new ThreatImpactReport(null, List.of(), "INSUFFICIENT DATA — no threat impact calculated.");
        }

        List<ThreatImpactItem> items = new ArrayList<>();
        NetworkRiskEngine.RiskWeights weights = NetworkRiskEngine.getWeights();

        // 1. Contribution from unauthorized / unregistered devices
        List<DeviceRiskEvaluator.DeviceRiskProfile> offendingDevices = new ArrayList<>();
        if (devices != null) {
            for (DeviceRiskEvaluator.DeviceRiskProfile d : devices) {
                String auth = d.authorizationStatus != null ? d.authorizationStatus.toUpperCase(Locale.ROOT) : "";
                if (auth.contains("UNAUTHORIZED") || auth.contains("UNREGISTERED") || auth.contains("BLOCKED")) {
                    offendingDevices.add(d);
                }
            }
        }
        double totalUnauthWeighted = findWeightedContribution(assessment, "Unauthorized Devices");
        if (!offendingDevices.isEmpty() && totalUnauthWeighted > 0.0) {
            double perDeviceShare = round2(totalUnauthWeighted / offendingDevices.size());
            for (DeviceRiskEvaluator.DeviceRiskProfile d : offendingDevices) {
                items.add(new ThreatImpactItem(
                        "UNAUTHORIZED DEVICE",
                        d.deviceName + " (" + d.ipAddress + ")",
                        d.riskPercentage >= 75.0 ? "CRITICAL" : "HIGH",
                        perDeviceShare,
                        d.authorizationStatus,
                        d.explanation,
                        d.lastSeen
                ));
            }
        }

        // 2. Contribution from active unresolved security_alerts grouped by IP & alert_type
        double totalThreatsWeighted = findWeightedContribution(assessment, "Critical Threats");
        if (totalThreatsWeighted > 0.0) {
            List<AlertGroup> openGroups = loadOpenAlertGroups();
            int totalGroupEvents = 0;
            for (AlertGroup g : openGroups) {
                totalGroupEvents += Math.max(1, g.count);
            }
            for (AlertGroup g : openGroups) {
                double share = totalGroupEvents > 0
                        ? round2(totalThreatsWeighted * ((double) Math.max(1, g.count) / totalGroupEvents))
                        : 0.0;
                String sev = (g.alertType.toUpperCase(Locale.ROOT).contains("UNAUTHORIZED")
                        || g.alertType.toUpperCase(Locale.ROOT).contains("CRITICAL")
                        || g.count >= 3) ? "CRITICAL" : "HIGH";
                items.add(new ThreatImpactItem(
                        "OPEN INCIDENT (" + g.alertType + ")",
                        g.deviceIp,
                        sev,
                        share,
                        "Unresolved (" + g.count + "x)",
                        g.latestDescription,
                        g.latestTime != null ? g.latestTime.toString() : "-"
                ));
            }
        }

        // 3. Contribution from behaviour findings (Rule-Based & Statistical)
        if (behaviour != null && behaviour.findings != null && !behaviour.findings.isEmpty()) {
            double behavBudget = findWeightedContribution(assessment, "Suspicious Behaviour")
                    + findWeightedContribution(assessment, "Authentication Failures")
                    + findWeightedContribution(assessment, "Abnormal Connection Patterns");
            double rawSum = 0.0;
            for (NetworkBehaviourAnalyzer.BehaviourFinding f : behaviour.findings) {
                rawSum += Math.max(1.0, f.scoreImpact);
            }
            for (NetworkBehaviourAnalyzer.BehaviourFinding f : behaviour.findings) {
                double impact = rawSum > 0.0 ? round2(behavBudget * (Math.max(1.0, f.scoreImpact) / rawSum)) : 0.0;
                items.add(new ThreatImpactItem(
                        f.category + " [" + f.methodLabel + "]",
                        f.ipAddress,
                        f.severity,
                        impact,
                        "Observed (" + f.eventCount + ")",
                        f.explanation,
                        f.observedAt
                ));
            }
        }

        // 4. Contribution from system security health posture
        double healthWeighted = findWeightedContribution(assessment, "System Security Health");
        if (healthWeighted > 0.0) {
            String healthReason = findReason(assessment, "System Security Health");
            items.add(new ThreatImpactItem(
                    "SYSTEM HEALTH",
                    "WIFINEXUS Infrastructure",
                    healthWeighted >= (weights.systemHealth * 0.6) ? "MEDIUM" : "LOW",
                    round2(healthWeighted),
                    "Active",
                    healthReason,
                    assessment.calculatedAt.toString()
            ));
        }

        items.sort(Comparator.comparingDouble((ThreatImpactItem i) -> i.estimatedRiskImpact).reversed());

        ThreatImpactItem top = items.isEmpty() ? null : items.get(0);
        String headline = top == null
                ? "No active threat contributors — network risk is nominal."
                : String.format(Locale.ROOT, "Top Risk Contributor: %s on %s (+%.2f%% network risk)",
                        top.sourceType, top.targetEntity, top.estimatedRiskImpact);

        return new ThreatImpactReport(top, items, headline);
    }

    private static double findWeightedContribution(NetworkRiskEngine.NetworkRiskAssessment a, String indicatorName) {
        for (NetworkRiskEngine.RiskContributor c : a.contributors) {
            if (indicatorName.equalsIgnoreCase(c.indicatorName)) {
                return c.weightedContribution;
            }
        }
        return 0.0;
    }

    private static String findReason(NetworkRiskEngine.NetworkRiskAssessment a, String indicatorName) {
        for (NetworkRiskEngine.RiskContributor c : a.contributors) {
            if (indicatorName.equalsIgnoreCase(c.indicatorName)) {
                return c.reason;
            }
        }
        return "";
    }

    private static final class AlertGroup {
        final String deviceIp;
        final String alertType;
        final int count;
        final String latestDescription;
        final Timestamp latestTime;

        AlertGroup(String deviceIp, String alertType, int count, String latestDescription, Timestamp latestTime) {
            this.deviceIp = deviceIp;
            this.alertType = alertType;
            this.count = count;
            this.latestDescription = latestDescription;
            this.latestTime = latestTime;
        }
    }

    private static List<AlertGroup> loadOpenAlertGroups() {
        List<AlertGroup> groups = new ArrayList<>();
        String sql = """
            SELECT device_ip, alert_type, COUNT(*) AS cnt,
                   MAX(description) AS descr, MAX(alert_time) AS latest_ts
            FROM security_alerts
            WHERE status = 'Unresolved'
            GROUP BY device_ip, alert_type
            ORDER BY cnt DESC, latest_ts DESC
            LIMIT 40
            """;
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                groups.add(new AlertGroup(
                        rs.getString("device_ip"),
                        rs.getString("alert_type"),
                        rs.getInt("cnt"),
                        rs.getString("descr") != null ? rs.getString("descr") : "Open security alert",
                        rs.getTimestamp("latest_ts")
                ));
            }
        } catch (SQLException e) {
            AppLogger.warn("INTELLIGENCE", "ThreatImpactCalculator failed loading open alert groups: " + e.getMessage());
        }
        return groups;
    }

    private static double round2(double v) {
        return Math.round(v * 100.0) / 100.0;
    }
}
