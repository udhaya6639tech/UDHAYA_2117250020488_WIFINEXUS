package com.wifinexus.intelligence;

import com.wifinexus.access.AccessControlService;
import com.wifinexus.access.NetworkAccessController;
import com.wifinexus.config.AppConfig;
import com.wifinexus.config.AppLogger;
import com.wifinexus.database.DatabaseConnection;
import com.wifinexus.database.SecurityAlertManager;
import com.wifinexus.network.BridgeRelayState;
import com.wifinexus.network.NetworkDeviceScanner;
import com.wifinexus.network.WifinexusTcpServer;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Weighted 6-Indicator Network Risk Scoring Engine (0 - 100%).
 *
 * Default Indicator Weights (Total = 100%):
 *   1. Unauthorized Devices        : 30%
 *   2. Critical Threats            : 25%
 *   3. Suspicious Behaviour        : 15%
 *   4. Authentication Failures     : 10%
 *   5. Abnormal Connection Patterns: 10%
 *   6. System Security Health      : 10%
 *
 * Risk Classifications:
 *   0  - 20  : SAFE
 *   21 - 40  : LOW
 *   41 - 60  : MEDIUM
 *   61 - 80  : HIGH
 *   81 - 100 : CRITICAL
 *   Missing telemetry / DB offline : INSUFFICIENT DATA (never fakes SAFE)
 */
public final class NetworkRiskEngine {

    public static final String CLASS_SAFE = "SAFE";
    public static final String CLASS_LOW = "LOW";
    public static final String CLASS_MEDIUM = "MEDIUM";
    public static final String CLASS_HIGH = "HIGH";
    public static final String CLASS_CRITICAL = "CRITICAL";
    public static final String CLASS_INSUFFICIENT = "INSUFFICIENT DATA";

    public static final class RiskWeights {
        public final double unauthorizedDevices;
        public final double criticalThreats;
        public final double suspiciousBehaviour;
        public final double authFailures;
        public final double abnormalPatterns;
        public final double systemHealth;

        public RiskWeights(double unauthorizedDevices, double criticalThreats,
                           double suspiciousBehaviour, double authFailures,
                           double abnormalPatterns, double systemHealth) {
            double total = unauthorizedDevices + criticalThreats + suspiciousBehaviour
                    + authFailures + abnormalPatterns + systemHealth;
            if (total <= 0.0) {
                this.unauthorizedDevices = 30.0;
                this.criticalThreats = 25.0;
                this.suspiciousBehaviour = 15.0;
                this.authFailures = 10.0;
                this.abnormalPatterns = 10.0;
                this.systemHealth = 10.0;
            } else {
                // Normalize cleanly to exact 100.0%
                double scale = 100.0 / total;
                this.unauthorizedDevices = round2(unauthorizedDevices * scale);
                this.criticalThreats = round2(criticalThreats * scale);
                this.suspiciousBehaviour = round2(suspiciousBehaviour * scale);
                this.authFailures = round2(authFailures * scale);
                this.abnormalPatterns = round2(abnormalPatterns * scale);
                this.systemHealth = round2(100.0 - (this.unauthorizedDevices + this.criticalThreats
                        + this.suspiciousBehaviour + this.authFailures + this.abnormalPatterns));
            }
        }

        public static RiskWeights defaults() {
            return new RiskWeights(30.0, 25.0, 15.0, 10.0, 10.0, 10.0);
        }
    }

    public static final class RiskContributor {
        public final String indicatorName;
        public final double weightPercent;
        public final double rawScore;
        public final double weightedContribution;
        public final int eventCount;
        public final String reason;

        public RiskContributor(String indicatorName, double weightPercent, double rawScore,
                               double weightedContribution, int eventCount, String reason) {
            this.indicatorName = indicatorName;
            this.weightPercent = weightPercent;
            this.rawScore = rawScore;
            this.weightedContribution = weightedContribution;
            this.eventCount = eventCount;
            this.reason = reason;
        }
    }

    public static final class NetworkRiskAssessment {
        public final boolean dataAvailable;
        public final double riskPercentage;
        public final String classification;
        public final String dataConfidence;
        public final List<RiskContributor> contributors;
        public final int registeredDeviceCount;
        public final int authorizedDeviceCount;
        public final int unauthorizedDeviceCount;
        public final int unregisteredDetectedCount;
        public final int unresolvedAlertCount;
        public final int uniqueAlertSourceCount;
        public final boolean databaseConnected;
        public final boolean esp32Connected;
        public final boolean tcpServerRunning;
        public final boolean apSupportsBlocking;
        public final String summaryReason;
        public final LocalDateTime calculatedAt;

        public NetworkRiskAssessment(boolean dataAvailable, double riskPercentage,
                                     String classification, String dataConfidence,
                                     List<RiskContributor> contributors,
                                     int registeredDeviceCount, int authorizedDeviceCount,
                                     int unauthorizedDeviceCount, int unregisteredDetectedCount,
                                     int unresolvedAlertCount, int uniqueAlertSourceCount,
                                     boolean databaseConnected, boolean esp32Connected,
                                     boolean tcpServerRunning, boolean apSupportsBlocking,
                                     String summaryReason, LocalDateTime calculatedAt) {
            this.dataAvailable = dataAvailable;
            this.riskPercentage = riskPercentage;
            this.classification = classification;
            this.dataConfidence = dataConfidence;
            this.contributors = Collections.unmodifiableList(contributors);
            this.registeredDeviceCount = registeredDeviceCount;
            this.authorizedDeviceCount = authorizedDeviceCount;
            this.unauthorizedDeviceCount = unauthorizedDeviceCount;
            this.unregisteredDetectedCount = unregisteredDetectedCount;
            this.unresolvedAlertCount = unresolvedAlertCount;
            this.uniqueAlertSourceCount = uniqueAlertSourceCount;
            this.databaseConnected = databaseConnected;
            this.esp32Connected = esp32Connected;
            this.tcpServerRunning = tcpServerRunning;
            this.apSupportsBlocking = apSupportsBlocking;
            this.summaryReason = summaryReason;
            this.calculatedAt = calculatedAt;
        }
    }

    private static volatile RiskWeights configuredWeights = loadInitialWeights();

    private NetworkRiskEngine() {
    }

    private static RiskWeights loadInitialWeights() {
        return new RiskWeights(
                AppConfig.getInt("risk.weight.unauthorized", "WIFINEXUS_RISK_W_UNAUTHORIZED", 30),
                AppConfig.getInt("risk.weight.threats", "WIFINEXUS_RISK_W_THREATS", 25),
                AppConfig.getInt("risk.weight.suspicious", "WIFINEXUS_RISK_W_SUSPICIOUS", 15),
                AppConfig.getInt("risk.weight.auth_failures", "WIFINEXUS_RISK_W_AUTH", 10),
                AppConfig.getInt("risk.weight.abnormal_patterns", "WIFINEXUS_RISK_W_ABNORMAL", 10),
                AppConfig.getInt("risk.weight.system_health", "WIFINEXUS_RISK_W_HEALTH", 10)
        );
    }

    public static RiskWeights getWeights() {
        return configuredWeights;
    }

    public static void setWeights(RiskWeights weights) {
        if (weights != null) {
            configuredWeights = weights;
            AppLogger.info("INTELLIGENCE", String.format(Locale.ROOT,
                    "Updated risk weights -> Unauth=%.1f%%, Threats=%.1f%%, Suspicious=%.1f%%, Auth=%.1f%%, Abnormal=%.1f%%, Health=%.1f%%",
                    weights.unauthorizedDevices, weights.criticalThreats, weights.suspiciousBehaviour,
                    weights.authFailures, weights.abnormalPatterns, weights.systemHealth));
        }
    }

    /**
     * Maps a 0-100 risk percentage to its strict classification tier.
     */
    public static String classifyRisk(double riskPercentage) {
        if (riskPercentage < 0.0 || Double.isNaN(riskPercentage)) {
            return CLASS_INSUFFICIENT;
        }
        if (riskPercentage <= 20.0) return CLASS_SAFE;
        if (riskPercentage <= 40.0) return CLASS_LOW;
        if (riskPercentage <= 60.0) return CLASS_MEDIUM;
        if (riskPercentage <= 80.0) return CLASS_HIGH;
        return CLASS_CRITICAL;
    }

    /**
     * Evaluates the real-time network risk score from live MySQL telemetry,
     * behaviour analysis, device risk profiles, Nmap scanner state, and hardware status.
     */
    public static NetworkRiskAssessment evaluate(
            NetworkBehaviourAnalyzer.BehaviourAnalysisReport behaviourReport,
            List<DeviceRiskEvaluator.DeviceRiskProfile> deviceProfiles) {

        LocalDateTime now = LocalDateTime.now();
        RiskWeights w = configuredWeights;

        boolean dbConnected = false;
        int registeredCount = 0;
        int authorizedCount = 0;
        int unauthorizedDbCount = 0;
        int unresolvedAlerts = 0;
        int uniqueUnresolvedSources = 0;
        int criticalTypeAlerts = 0;

        try (Connection con = DatabaseConnection.getConnection()) {
            dbConnected = con != null && con.isValid(2);
            if (dbConnected) {
                // Registered device breakdown
                String devSql = """
                    SELECT COUNT(*) AS total,
                           SUM(CASE WHEN LOWER(IFNULL(authorization_status, status)) IN ('authorized', 'online')
                                    THEN 1 ELSE 0 END) AS auth_cnt,
                           SUM(CASE WHEN LOWER(IFNULL(authorization_status, status)) IN ('unauthorized', 'blocked')
                                    THEN 1 ELSE 0 END) AS unauth_cnt
                    FROM devices
                    """;
                try (PreparedStatement ps = con.prepareStatement(devSql);
                     ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        registeredCount = rs.getInt("total");
                        authorizedCount = rs.getInt("auth_cnt");
                        unauthorizedDbCount = rs.getInt("unauth_cnt");
                    }
                }

                // Deduplicated open alerts count (total + unique device_ip + critical types)
                String alertSql = """
                    SELECT COUNT(*) AS open_cnt,
                           COUNT(DISTINCT device_ip) AS unique_ips,
                           SUM(CASE WHEN UPPER(alert_type) LIKE '%UNAUTHORIZED%'
                                      OR UPPER(alert_type) LIKE '%INTRUSION%'
                                      OR UPPER(alert_type) LIKE '%CRITICAL%'
                                      OR UPPER(alert_type) LIKE '%THREAT%'
                                    THEN 1 ELSE 0 END) AS crit_cnt
                    FROM security_alerts
                    WHERE status = 'Unresolved'
                    """;
                try (PreparedStatement ps = con.prepareStatement(alertSql);
                     ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        unresolvedAlerts = rs.getInt("open_cnt");
                        uniqueUnresolvedSources = rs.getInt("unique_ips");
                        criticalTypeAlerts = rs.getInt("crit_cnt");
                    }
                }
            }
        } catch (SQLException e) {
            AppLogger.warn("INTELLIGENCE", "Database unreachable during risk calculation: " + e.getMessage());
            dbConnected = false;
        }

        boolean cloudMode = AppConfig.isCloudMode();
        BridgeRelayState.BridgeTelemetry bridgeTel = (cloudMode && BridgeRelayState.isBridgeOnline())
                ? BridgeRelayState.getLatestTelemetry() : null;
        boolean esp32Connected = cloudMode
                ? (bridgeTel != null && bridgeTel.esp32Connected)
                : WifinexusTcpServer.isEsp32Connected();
        boolean tcpRunning = cloudMode
                ? (bridgeTel != null && bridgeTel.tcpServerRunning)
                : WifinexusTcpServer.isRunning();
        NetworkAccessController controller = AccessControlService.getController();
        boolean apSupportsBlocking = (cloudMode && bridgeTel != null)
                ? bridgeTel.apSupportsEnforcement
                : (controller != null && controller.supportsRealEnforcement());

        // Missing data guard: NEVER fake SAFE when MySQL is unavailable
        if (!dbConnected) {
            List<RiskContributor> missingContribs = List.of(
                    new RiskContributor("Database Telemetry", 100.0, 100.0, 100.0, 0,
                            "MySQL database unreachable — cannot compute trustworthy network risk.")
            );
            return new NetworkRiskAssessment(
                    false, -1.0, CLASS_INSUFFICIENT, CLASS_INSUFFICIENT,
                    missingContribs, 0, 0, 0, 0, 0, 0,
                    false, esp32Connected, tcpRunning, apSupportsBlocking,
                    "INSUFFICIENT DATA: MySQL database connection is offline.", now
            );
        }

        // Count unregistered hosts from latest Nmap scan (local or bridge) & live authoritative hotspot unauthorized clients
        Set<String> unregisteredIps = new LinkedHashSet<>();
        NetworkDeviceScanner.ScanResult scan = NetworkDeviceScanner.getLastScanResult();
        boolean hasScanData = scan != null;
        if (scan != null && scan.detectedDevices != null) {
            for (NetworkDeviceScanner.DetectedDevice d : scan.detectedDevices) {
                if (!d.isLocalHost && !d.isGateway && !d.registered && d.ipAddress != null) {
                    unregisteredIps.add(d.ipAddress);
                }
            }
        }
        if (cloudMode) {
            BridgeRelayState.BridgeScanSnapshot bridgeScan = BridgeRelayState.getLatestScanSnapshot();
            if (bridgeScan != null) {
                hasScanData = true;
                Set<String> knownRegIps = new LinkedHashSet<>();
                if (deviceProfiles != null) {
                    for (DeviceRiskEvaluator.DeviceRiskProfile p : deviceProfiles) {
                        if (p.registered && p.ipAddress != null) {
                            knownRegIps.add(p.ipAddress);
                        }
                    }
                }
                for (BridgeRelayState.BridgeScanHost h : bridgeScan.hosts) {
                    if (h.ipAddress != null && !h.ipAddress.equals(bridgeScan.localIp)
                            && !h.ipAddress.equals(bridgeScan.gatewayIp)
                            && !knownRegIps.contains(h.ipAddress)) {
                        unregisteredIps.add(h.ipAddress);
                    }
                }
            }
        }
        int liveHotspotUnauth = com.wifinexus.hotspot.LiveConnectedDeviceManager.getLiveUnauthorizedCount();
        for (String hIp : com.wifinexus.hotspot.LiveConnectedDeviceManager.getLiveUnauthorizedIps()) {
            unregisteredIps.add(hIp);
        }
        int unregisteredDetectedCount = Math.max(unregisteredIps.size(), liveHotspotUnauth);
        int totalUnauthorizedEntities = unauthorizedDbCount + unregisteredDetectedCount;

        // Also check if zero devices and zero telemetry logs exist at all
        int totalSamples = behaviourReport != null ? behaviourReport.totalTelemetrySamples : 0;
        if (registeredCount == 0 && totalSamples == 0 && !hasScanData) {
            return new NetworkRiskAssessment(
                    false, -1.0, CLASS_INSUFFICIENT, CLASS_INSUFFICIENT,
                    List.of(), 0, 0, 0, 0, 0, 0,
                    true, esp32Connected, tcpRunning, apSupportsBlocking,
                    "INSUFFICIENT DATA: No registered devices, logs, or network scans available yet.", now
            );
        }

        // ---------------------------------------------------------------------
        // INDICATOR 1: Unauthorized Devices (default 30%)
        // ---------------------------------------------------------------------
        double unauthRaw;
        String unauthReason;
        if (totalUnauthorizedEntities == 0) {
            unauthRaw = 0.0;
            unauthReason = "0 unauthorized registered devices and 0 unregistered scan hosts.";
        } else {
            // 1 unauthorized = 55, 2 = 80, 3+ = 100 (capped)
            unauthRaw = clamp0to100(30.0 + totalUnauthorizedEntities * 25.0);
            unauthReason = String.format("%d unauthorized registered device(s) + %d unregistered detected host(s).",
                    unauthorizedDbCount, unregisteredDetectedCount);
        }

        // ---------------------------------------------------------------------
        // INDICATOR 2: Critical Threats / Unresolved Incidents (default 25%)
        // Deduplicated by unique source IP + capped repeat penalty so duplicates never overflow
        // ---------------------------------------------------------------------
        double threatsRaw;
        String threatsReason;
        if (unresolvedAlerts == 0) {
            threatsRaw = 0.0;
            threatsReason = "0 unresolved security alerts or active incidents.";
        } else {
            // Base from unique offending IPs (each unique source = 32 pts) + logarithmic volume pressure
            double uniqueComponent = uniqueUnresolvedSources * 32.0;
            double critComponent = Math.min(30.0, criticalTypeAlerts * 6.0);
            double volumeComponent = Math.min(20.0, Math.log1p(unresolvedAlerts) * 6.5);
            threatsRaw = clamp0to100(uniqueComponent + critComponent + volumeComponent);
            threatsReason = String.format("%d unresolved alert(s) across %d unique IP(s) (%d critical/unauthorized type).",
                    unresolvedAlerts, uniqueUnresolvedSources, criticalTypeAlerts);
        }

        // ---------------------------------------------------------------------
        // INDICATOR 3: Suspicious Behaviour (default 15%)
        // ---------------------------------------------------------------------
        double suspiciousRaw = (behaviourReport != null && behaviourReport.dataAvailable)
                ? behaviourReport.suspiciousBehaviourScore : 0.0;
        int suspiciousCount = behaviourReport != null ? behaviourReport.totalSuspiciousEvents24h : 0;
        String suspiciousReason = suspiciousRaw > 0.0
                ? String.format("%d suspicious event(s) detected in last 24h via rule-based/statistical analysis.", suspiciousCount)
                : "No repeated unauthorized bursts or repeated threat spikes in last 24h.";

        // ---------------------------------------------------------------------
        // INDICATOR 4: Authentication Failures (default 10%)
        // ---------------------------------------------------------------------
        double authFailRaw = (behaviourReport != null && behaviourReport.dataAvailable)
                ? behaviourReport.authFailureScore : 0.0;
        int authFailCount = behaviourReport != null ? behaviourReport.totalAuthFailures24h : 0;
        String authFailReason = authFailCount > 0
                ? authFailCount + " failed authentication attempt(s) detected in logs/session."
                : "0 authentication failures detected.";

        // ---------------------------------------------------------------------
        // INDICATOR 5: Abnormal Connection Patterns (default 10%)
        // ---------------------------------------------------------------------
        double abnormalRaw = (behaviourReport != null && behaviourReport.dataAvailable)
                ? behaviourReport.abnormalConnectionScore : 0.0;
        int abnormalCount = behaviourReport != null ? behaviourReport.totalAbnormalPatterns24h : 0;
        String abnormalReason = abnormalRaw > 0.0
                ? abnormalCount + " abnormal frequency, off-hours, or baseline-shift connection event(s)."
                : "Connection frequency and access hours within observed baseline.";

        // ---------------------------------------------------------------------
        // INDICATOR 6: System Security Health (default 10%)
        // Reflects real monitoring/enforcement posture honestly
        // ---------------------------------------------------------------------
        double healthRaw = 0.0;
        List<String> healthIssues = new ArrayList<>();
        if (!tcpRunning) {
            healthRaw += 35.0;
            healthIssues.add("TCP Server stopped");
        }
        if (!esp32Connected) {
            healthRaw += 35.0;
            healthIssues.add("ESP32 hardware sensor disconnected");
        }
        if (!apSupportsBlocking) {
            healthRaw += 20.0;
            healthIssues.add("AP blocking unavailable (Monitoring Only)");
        }
        if (!hasScanData) {
            healthRaw += 10.0;
            healthIssues.add("No Nmap subnet scan run this session");
        }
        healthRaw = clamp0to100(healthRaw);
        String healthReason = healthIssues.isEmpty()
                ? "All security subsystems online (MySQL, TCP Server, ESP32, Active AP Enforcement, Scanner)."
                : String.join("; ", healthIssues) + ".";

        // Assemble weighted contributors
        List<RiskContributor> contributors = new ArrayList<>();
        contributors.add(buildContributor("Unauthorized Devices", w.unauthorizedDevices, unauthRaw, totalUnauthorizedEntities, unauthReason));
        contributors.add(buildContributor("Critical Threats", w.criticalThreats, threatsRaw, unresolvedAlerts, threatsReason));
        contributors.add(buildContributor("Suspicious Behaviour", w.suspiciousBehaviour, suspiciousRaw, suspiciousCount, suspiciousReason));
        contributors.add(buildContributor("Authentication Failures", w.authFailures, authFailRaw, authFailCount, authFailReason));
        contributors.add(buildContributor("Abnormal Connection Patterns", w.abnormalPatterns, abnormalRaw, abnormalCount, abnormalReason));
        contributors.add(buildContributor("System Security Health", w.systemHealth, healthRaw, healthIssues.size(), healthReason));

        double totalWeightedRisk = 0.0;
        for (RiskContributor c : contributors) {
            totalWeightedRisk += c.weightedContribution;
        }
        double finalRisk = round1(clamp0to100(totalWeightedRisk));
        String classification = classifyRisk(finalRisk);

        // Compute honest Data Confidence based on active telemetry feeds
        String confidence = computeDataConfidence(dbConnected, registeredCount, totalSamples, hasScanData, esp32Connected);

        // Identify top contributor for concise summary
        RiskContributor top = contributors.get(0);
        for (RiskContributor c : contributors) {
            if (c.weightedContribution > top.weightedContribution) {
                top = c;
            }
        }
        String summaryReason = finalRisk <= 0.1
                ? "All weighted security indicators are nominal."
                : String.format(Locale.ROOT, "Primary risk driver: %s (+%.1f%% weighted) — %s",
                        top.indicatorName, top.weightedContribution, top.reason);

        return new NetworkRiskAssessment(
                true, finalRisk, classification, confidence,
                contributors, registeredCount, authorizedCount,
                totalUnauthorizedEntities, unregisteredDetectedCount,
                unresolvedAlerts, uniqueUnresolvedSources,
                dbConnected, esp32Connected, tcpRunning, apSupportsBlocking,
                summaryReason, now
        );
    }

    private static RiskContributor buildContributor(String name, double weightPercent,
                                                    double rawScore, int eventCount, String reason) {
        double weighted = round2((rawScore * weightPercent) / 100.0);
        return new RiskContributor(name, weightPercent, round1(rawScore), weighted, eventCount, reason);
    }

    private static String computeDataConfidence(boolean dbOk, int registeredDevices,
                                                int telemetrySamples, boolean hasLiveScan,
                                                boolean esp32Online) {
        if (!dbOk) return CLASS_INSUFFICIENT;
        int feeds = 1; // MySQL active
        if (registeredDevices > 0) feeds++;
        if (telemetrySamples >= 5) feeds++;
        if (hasLiveScan) feeds++;
        if (esp32Online) feeds++;

        if (feeds >= 4) return "HIGH";
        if (feeds >= 3) return "MEDIUM";
        return "LOW";
    }

    private static double clamp0to100(double v) {
        return Math.max(0.0, Math.min(100.0, v));
    }

    private static double round1(double v) {
        return Math.round(v * 10.0) / 10.0;
    }

    private static double round2(double v) {
        return Math.round(v * 100.0) / 100.0;
    }
}
