package com.wifinexus.intelligence;

import com.wifinexus.config.AppLogger;
import com.wifinexus.database.DatabaseConnection;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Pure Java 21 Rule-Based and Statistical Network Behaviour Analyzer.
 *
 * IMPORTANT TRANSPARENCY NOTE:
 * This analyzer uses deterministic rule-based thresholds and classical descriptive
 * statistics (mean, standard deviation, burst ratios, and baseline rate deltas)
 * over real MySQL security telemetry and application logs. It does NOT claim to
 * use machine learning or neural networks.
 */
public final class NetworkBehaviourAnalyzer {

    public static final String METHODOLOGY_NOTE =
            "Rule-Based & Statistical Analysis (Java 21 descriptive statistics & deterministic rules; not machine learning).";

    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    public static final class BehaviourFinding {
        public final String category;
        public final String ipAddress;
        public final String severity;
        public final double scoreImpact;
        public final int eventCount;
        public final String methodLabel;
        public final String explanation;
        public final String observedAt;

        public BehaviourFinding(String category, String ipAddress, String severity,
                                double scoreImpact, int eventCount, String methodLabel,
                                String explanation, String observedAt) {
            this.category = category;
            this.ipAddress = ipAddress;
            this.severity = severity;
            this.scoreImpact = scoreImpact;
            this.eventCount = eventCount;
            this.methodLabel = methodLabel;
            this.explanation = explanation;
            this.observedAt = observedAt;
        }
    }

    public static final class DeviceBehaviourStats {
        public final String ipAddress;
        public int connections24h;
        public int connectionsPrev7d;
        public int unauthorizedAttempts24h;
        public int unauthorizedAttemptsTotal;
        public int authFailures24h;
        public int suspiciousPatterns24h;
        public int offHoursEvents24h;
        public int unresolvedAlerts;
        public int totalAlerts;
        public Timestamp lastActivity;

        public DeviceBehaviourStats(String ipAddress) {
            this.ipAddress = ipAddress;
        }
    }

    public static final class BehaviourAnalysisReport {
        public final boolean dataAvailable;
        public final int totalTelemetrySamples;
        public final int totalAuthFailures24h;
        public final int totalUnauthorizedAttempts24h;
        public final int totalSuspiciousEvents24h;
        public final int totalAbnormalPatterns24h;
        public final double suspiciousBehaviourScore;
        public final double authFailureScore;
        public final double abnormalConnectionScore;
        public final List<BehaviourFinding> findings;
        public final Map<String, DeviceBehaviourStats> perIpStats;
        public final String methodologyNote;

        public BehaviourAnalysisReport(boolean dataAvailable,
                                       int totalTelemetrySamples,
                                       int totalAuthFailures24h,
                                       int totalUnauthorizedAttempts24h,
                                       int totalSuspiciousEvents24h,
                                       int totalAbnormalPatterns24h,
                                       double suspiciousBehaviourScore,
                                       double authFailureScore,
                                       double abnormalConnectionScore,
                                       List<BehaviourFinding> findings,
                                       Map<String, DeviceBehaviourStats> perIpStats) {
            this.dataAvailable = dataAvailable;
            this.totalTelemetrySamples = totalTelemetrySamples;
            this.totalAuthFailures24h = totalAuthFailures24h;
            this.totalUnauthorizedAttempts24h = totalUnauthorizedAttempts24h;
            this.totalSuspiciousEvents24h = totalSuspiciousEvents24h;
            this.totalAbnormalPatterns24h = totalAbnormalPatterns24h;
            this.suspiciousBehaviourScore = suspiciousBehaviourScore;
            this.authFailureScore = authFailureScore;
            this.abnormalConnectionScore = abnormalConnectionScore;
            this.findings = Collections.unmodifiableList(findings);
            this.perIpStats = Collections.unmodifiableMap(perIpStats);
            this.methodologyNote = METHODOLOGY_NOTE;
        }
    }

    private NetworkBehaviourAnalyzer() {
    }

    /**
     * Performs a full live behaviour analysis across MySQL security logs, alerts,
     * enforcement logs, and in-memory authentication logs.
     */
    public static BehaviourAnalysisReport analyze() {
        Map<String, DeviceBehaviourStats> ipMap = new LinkedHashMap<>();
        List<BehaviourFinding> findings = new ArrayList<>();
        String nowStr = LocalDateTime.now().format(TIME_FMT);

        int totalSamples = 0;
        int totalAuthFailures = 0;
        int totalUnauthAttempts = 0;
        int totalOffHours = 0;

        try (Connection con = DatabaseConnection.getConnection()) {
            // 1. Analyze server_security_logs per IP (24h window + prior 7d baseline)
            String logSql = """
                SELECT ip_address,
                       SUM(CASE WHEN event_time >= DATE_SUB(NOW(), INTERVAL 24 HOUR) THEN 1 ELSE 0 END) AS cnt_24h,
                       SUM(CASE WHEN event_time < DATE_SUB(NOW(), INTERVAL 24 HOUR)
                                 AND event_time >= DATE_SUB(NOW(), INTERVAL 8 DAY) THEN 1 ELSE 0 END) AS cnt_prev7d,
                       SUM(CASE WHEN event_time >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
                                 AND UPPER(connection_status) IN ('UNAUTHORIZED', 'REJECTED', 'DENIED', 'BLOCKED')
                                THEN 1 ELSE 0 END) AS unauth_24h,
                       SUM(CASE WHEN UPPER(connection_status) IN ('UNAUTHORIZED', 'REJECTED', 'DENIED', 'BLOCKED')
                                THEN 1 ELSE 0 END) AS unauth_total,
                       SUM(CASE WHEN event_time >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
                                 AND (UPPER(connection_status) IN ('AUTH_FAILED', 'LOGIN_FAILED', 'AUTH_FAILURE', 'FAILED')
                                      OR UPPER(connection_status) LIKE '%FAIL%'
                                      OR UPPER(IFNULL(description, '')) LIKE '%AUTH%FAIL%'
                                      OR UPPER(IFNULL(description, '')) LIKE '%LOGIN%FAIL%'
                                      OR UPPER(IFNULL(description, '')) LIKE '%INVALID%PASSWORD%')
                                THEN 1 ELSE 0 END) AS auth_fail_24h,
                       SUM(CASE WHEN event_time >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
                                 AND HOUR(event_time) >= 0 AND HOUR(event_time) < 5
                                THEN 1 ELSE 0 END) AS off_hours_24h,
                       MAX(event_time) AS last_ts
                FROM server_security_logs
                GROUP BY ip_address
                """;
            try (PreparedStatement ps = con.prepareStatement(logSql);
                 ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    String ip = rs.getString("ip_address");
                    if (ip == null || ip.isBlank()) continue;
                    DeviceBehaviourStats stats = ipMap.computeIfAbsent(ip.trim(), DeviceBehaviourStats::new);
                    stats.connections24h = rs.getInt("cnt_24h");
                    stats.connectionsPrev7d = rs.getInt("cnt_prev7d");
                    stats.unauthorizedAttempts24h = rs.getInt("unauth_24h");
                    stats.unauthorizedAttemptsTotal = rs.getInt("unauth_total");
                    stats.authFailures24h = rs.getInt("auth_fail_24h");
                    stats.offHoursEvents24h = rs.getInt("off_hours_24h");
                    stats.lastActivity = rs.getTimestamp("last_ts");

                    totalSamples += stats.connections24h + stats.connectionsPrev7d;
                    totalAuthFailures += stats.authFailures24h;
                    totalUnauthAttempts += stats.unauthorizedAttempts24h;
                    totalOffHours += stats.offHoursEvents24h;
                }
            }

            // 2. Analyze security_alerts per IP (unresolved + historical repeats)
            String alertSql = """
                SELECT device_ip,
                       COUNT(*) AS total_alerts,
                       SUM(CASE WHEN status = 'Unresolved' THEN 1 ELSE 0 END) AS open_alerts,
                       SUM(CASE WHEN alert_time >= DATE_SUB(NOW(), INTERVAL 24 HOUR) THEN 1 ELSE 0 END) AS alerts_24h,
                       MAX(alert_time) AS last_alert
                FROM security_alerts
                GROUP BY device_ip
                """;
            Map<String, Integer> alerts24hByIp = new HashMap<>();
            try (PreparedStatement ps = con.prepareStatement(alertSql);
                 ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    String ip = rs.getString("device_ip");
                    if (ip == null || ip.isBlank()) continue;
                    DeviceBehaviourStats stats = ipMap.computeIfAbsent(ip.trim(), DeviceBehaviourStats::new);
                    stats.totalAlerts = rs.getInt("total_alerts");
                    stats.unresolvedAlerts = rs.getInt("open_alerts");
                    int a24 = rs.getInt("alerts_24h");
                    alerts24hByIp.put(ip.trim(), a24);
                    Timestamp lastA = rs.getTimestamp("last_alert");
                    if (stats.lastActivity == null || (lastA != null && lastA.after(stats.lastActivity))) {
                        stats.lastActivity = lastA;
                    }
                    totalSamples += stats.totalAlerts;
                }
            }

            // 3. Check in-memory AppLogger for real admin login failures in this session
            int runtimeAuthFailures = countRecentAppLoggerAuthFailures();
            if (runtimeAuthFailures > 0) {
                totalAuthFailures += runtimeAuthFailures;
                totalSamples += runtimeAuthFailures;
                String sev = runtimeAuthFailures >= 5 ? "HIGH" : (runtimeAuthFailures >= 3 ? "MEDIUM" : "LOW");
                findings.add(new BehaviourFinding(
                        "Repeated Authentication Failures",
                        "Admin Console",
                        sev,
                        Math.min(45.0, runtimeAuthFailures * 12.0),
                        runtimeAuthFailures,
                        "Rule-Based",
                        runtimeAuthFailures + " failed administrator authentication attempt(s) logged in active runtime session.",
                        nowStr
                ));
            }

            // 4. Statistical calculation: Mean & StdDev of 24h connection counts across active IPs
            List<Integer> activeCounts = new ArrayList<>();
            for (DeviceBehaviourStats s : ipMap.values()) {
                if (s.connections24h > 0) {
                    activeCounts.add(s.connections24h);
                }
            }
            double mean = 0.0;
            double stdDev = 0.0;
            if (!activeCounts.isEmpty()) {
                double sum = 0.0;
                for (int c : activeCounts) sum += c;
                mean = sum / activeCounts.size();
                double sqSum = 0.0;
                for (int c : activeCounts) sqSum += Math.pow(c - mean, 2);
                stdDev = Math.sqrt(sqSum / activeCounts.size());
            }

            // 5. Evaluate deterministic & statistical behavioural rules per IP
            int suspiciousEvents = 0;
            int abnormalPatterns = 0;

            for (DeviceBehaviourStats s : ipMap.values()) {
                String obsTime = s.lastActivity != null ? s.lastActivity.toString() : nowStr;

                // Rule A: Abnormal connection frequency (Statistical z-score OR absolute burst threshold >= 15/24h)
                boolean statisticalOutlier = activeCounts.size() >= 3
                        && stdDev > 0.5
                        && s.connections24h > (mean + 2.0 * stdDev)
                        && s.connections24h >= 8;
                boolean burstThreshold = s.connections24h >= 20;
                if (statisticalOutlier || burstThreshold) {
                    s.suspiciousPatterns24h++;
                    abnormalPatterns += s.connections24h;
                    String method = statisticalOutlier ? "Statistical (Mean+2σ)" : "Rule-Based Burst";
                    String reason = statisticalOutlier
                            ? String.format(Locale.ROOT,
                                    "Host %s recorded %d connections in 24h, exceeding network baseline mean %.1f + 2σ (σ=%.1f).",
                                    s.ipAddress, s.connections24h, mean, stdDev)
                            : String.format(Locale.ROOT,
                                    "Host %s generated high connection burst (%d events in 24h, threshold >= 20).",
                                    s.ipAddress, s.connections24h);
                    findings.add(new BehaviourFinding(
                            "Abnormal Connection Frequency",
                            s.ipAddress,
                            s.connections24h >= 35 ? "HIGH" : "MEDIUM",
                            Math.min(35.0, 12.0 + s.connections24h * 0.6),
                            s.connections24h,
                            method,
                            reason,
                            obsTime
                    ));
                }

                // Rule B: Sudden behavioural change vs prior 7-day daily baseline
                if (s.connections24h >= 6) {
                    double dailyBaseline = s.connectionsPrev7d / 7.0;
                    if (dailyBaseline >= 1.0 && s.connections24h >= dailyBaseline * 3.0) {
                        s.suspiciousPatterns24h++;
                        abnormalPatterns++;
                        findings.add(new BehaviourFinding(
                                "Sudden Behaviour Change",
                                s.ipAddress,
                                "MEDIUM",
                                18.0,
                                s.connections24h,
                                "Statistical Baseline Delta",
                                String.format(Locale.ROOT,
                                        "24h activity (%d events) is %.1fx higher than prior 7-day daily average (%.1f/day).",
                                        s.connections24h, s.connections24h / dailyBaseline, dailyBaseline),
                                obsTime
                        ));
                    }
                }

                // Rule C: Repeated unauthorized access attempts
                if (s.unauthorizedAttempts24h >= 2) {
                    suspiciousEvents += s.unauthorizedAttempts24h;
                    String sev = s.unauthorizedAttempts24h >= 5 ? "CRITICAL" : "HIGH";
                    findings.add(new BehaviourFinding(
                            "Repeated Unauthorized Attempts",
                            s.ipAddress,
                            sev,
                            Math.min(40.0, s.unauthorizedAttempts24h * 10.0),
                            s.unauthorizedAttempts24h,
                            "Rule-Based",
                            s.unauthorizedAttempts24h + " rejected/unauthorized TCP access attempts in the last 24 hours.",
                            obsTime
                    ));
                }

                // Rule D: Repeated authentication failures per host
                if (s.authFailures24h >= 2) {
                    suspiciousEvents += s.authFailures24h;
                    findings.add(new BehaviourFinding(
                            "Host Authentication Failures",
                            s.ipAddress,
                            s.authFailures24h >= 5 ? "HIGH" : "MEDIUM",
                            Math.min(35.0, s.authFailures24h * 9.0),
                            s.authFailures24h,
                            "Rule-Based",
                            s.authFailures24h + " authentication failures recorded for IP " + s.ipAddress + " in 24h.",
                            obsTime
                    ));
                }

                // Rule E: Unusual access hours (00:00 - 04:59 local time)
                if (s.offHoursEvents24h >= 3) {
                    s.suspiciousPatterns24h++;
                    abnormalPatterns += s.offHoursEvents24h;
                    findings.add(new BehaviourFinding(
                            "Unusual Access Hours",
                            s.ipAddress,
                            "LOW",
                            Math.min(18.0, s.offHoursEvents24h * 3.0),
                            s.offHoursEvents24h,
                            "Rule-Based",
                            s.offHoursEvents24h + " network events logged during off-hours (00:00–05:00) for " + s.ipAddress + ".",
                            obsTime
                    ));
                }

                // Rule F: Repeated threat / alert generation
                int recentAlerts = alerts24hByIp.getOrDefault(s.ipAddress, 0);
                if (recentAlerts >= 2 || s.unresolvedAlerts >= 2) {
                    suspiciousEvents += Math.max(recentAlerts, s.unresolvedAlerts);
                    String sev = (s.unresolvedAlerts >= 3 || recentAlerts >= 5) ? "HIGH" : "MEDIUM";
                    findings.add(new BehaviourFinding(
                            "Repeated Threat Events",
                            s.ipAddress,
                            sev,
                            Math.min(35.0, Math.max(recentAlerts, s.unresolvedAlerts) * 10.0),
                            Math.max(recentAlerts, s.unresolvedAlerts),
                            "Rule-Based",
                            String.format("Host %s triggered %d alert(s) in 24h (%d currently unresolved, %d lifetime total).",
                                    s.ipAddress, recentAlerts, s.unresolvedAlerts, s.totalAlerts),
                            obsTime
                    ));
                }
            }

            // Compute normalized 0-100 sub-scores (deduplicated per category so bursts never exceed 100)
            double suspiciousScore = computeNormalizedSuspiciousScore(findings, totalUnauthAttempts, suspiciousEvents);
            double authScore = computeNormalizedAuthFailureScore(totalAuthFailures);
            double abnormalScore = computeNormalizedAbnormalPatternScore(findings, abnormalPatterns, totalOffHours);

            return new BehaviourAnalysisReport(
                    true,
                    totalSamples,
                    totalAuthFailures,
                    totalUnauthAttempts,
                    suspiciousEvents,
                    abnormalPatterns,
                    suspiciousScore,
                    authScore,
                    abnormalScore,
                    findings,
                    ipMap
            );
        } catch (SQLException e) {
            AppLogger.warn("INTELLIGENCE", "Behaviour analysis could not query MySQL: " + e.getMessage());
            return new BehaviourAnalysisReport(
                    false, 0, 0, 0, 0, 0,
                    0.0, 0.0, 0.0,
                    List.of(),
                    Map.of()
            );
        }
    }

    private static int countRecentAppLoggerAuthFailures() {
        int count = 0;
        for (AppLogger.LogEntry entry : AppLogger.getEntries()) {
            if ("AUTH".equalsIgnoreCase(entry.component)) {
                String msg = entry.message != null ? entry.message.toLowerCase(Locale.ROOT) : "";
                if (msg.contains("failed") || msg.contains("invalid") || msg.contains("denied") || msg.contains("locked")) {
                    count++;
                }
            }
        }
        return count;
    }

    private static double computeNormalizedSuspiciousScore(List<BehaviourFinding> findings,
                                                           int unauthAttempts,
                                                           int suspiciousEvents) {
        double score = 0.0;
        for (BehaviourFinding f : findings) {
            if ("Repeated Unauthorized Attempts".equals(f.category)
                    || "Repeated Threat Events".equals(f.category)) {
                score += f.scoreImpact;
            }
        }
        if (score == 0.0 && unauthAttempts > 0) {
            score = Math.min(30.0, unauthAttempts * 10.0);
        }
        if (score == 0.0 && suspiciousEvents > 0) {
            score = Math.min(25.0, suspiciousEvents * 6.0);
        }
        return clamp0to100(score);
    }

    private static double computeNormalizedAuthFailureScore(int totalAuthFailures) {
        if (totalAuthFailures <= 0) return 0.0;
        // 1 failure = 18, 2 = 34, 3 = 50, 5 = 78, >=7 = 100
        return clamp0to100(totalAuthFailures * 16.0 + 2.0);
    }

    private static double computeNormalizedAbnormalPatternScore(List<BehaviourFinding> findings,
                                                                int abnormalPatterns,
                                                                int offHoursEvents) {
        double score = 0.0;
        for (BehaviourFinding f : findings) {
            if ("Abnormal Connection Frequency".equals(f.category)
                    || "Sudden Behaviour Change".equals(f.category)
                    || "Unusual Access Hours".equals(f.category)) {
                score += f.scoreImpact;
            }
        }
        if (score == 0.0 && offHoursEvents > 0) {
            score = Math.min(12.0, offHoursEvents * 3.0);
        } else if (score == 0.0 && abnormalPatterns > 0) {
            score = Math.min(20.0, abnormalPatterns * 4.0);
        }
        return clamp0to100(score);
    }

    private static double clamp0to100(double v) {
        return Math.round(Math.max(0.0, Math.min(100.0, v)) * 10.0) / 10.0;
    }
}
