package com.wifinexus.intelligence;

import com.wifinexus.config.AppLogger;
import com.wifinexus.database.DatabaseConnection;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

/**
 * Persistent MySQL storage and time-series analytics for Network Security Intelligence.
 *
 * Manages five non-destructive tables:
 *   - network_risk_history
 *   - device_risk_history
 *   - risk_contributors
 *   - security_recommendations
 *   - risk_alert_history
 *
 * Uses PreparedStatements and JDBC transactions exclusively so existing WIFINEXUS
 * tables and records are never modified or dropped.
 */
public final class NetworkSecurityHistory {

    public enum TimePeriod {
        HOURLY("Hourly (Last 24h)"),
        DAILY("Daily (Last 30d)"),
        WEEKLY("Weekly (Last 12w)"),
        MONTHLY("Monthly (Last 12m)");

        private final String label;

        TimePeriod(String label) {
            this.label = label;
        }

        public String getLabel() {
            return label;
        }

        @Override
        public String toString() {
            return label;
        }
    }

    public static final class RiskHistoryPoint {
        public final long historyId;
        public final String periodLabel;
        public final double safetyPercentage;
        public final double riskPercentage;
        public final String classification;
        public final String dataConfidence;
        public final String trend;
        public final int authorizedCount;
        public final int unauthorizedCount;
        public final int criticalThreats;
        public final int sampleCount;
        public final Timestamp calculatedAt;

        public RiskHistoryPoint(long historyId, String periodLabel, double safetyPercentage,
                                double riskPercentage, String classification, String dataConfidence,
                                String trend, int authorizedCount, int unauthorizedCount,
                                int criticalThreats, int sampleCount, Timestamp calculatedAt) {
            this.historyId = historyId;
            this.periodLabel = periodLabel;
            this.safetyPercentage = safetyPercentage;
            this.riskPercentage = riskPercentage;
            this.classification = classification;
            this.dataConfidence = dataConfidence;
            this.trend = trend;
            this.authorizedCount = authorizedCount;
            this.unauthorizedCount = unauthorizedCount;
            this.criticalThreats = criticalThreats;
            this.sampleCount = sampleCount;
            this.calculatedAt = calculatedAt;
        }
    }

    public static final class PreviousReading {
        public final double safetyPercentage;
        public final double riskPercentage;
        public final String classification;
        public final Timestamp calculatedAt;

        public PreviousReading(double safetyPercentage, double riskPercentage,
                               String classification, Timestamp calculatedAt) {
            this.safetyPercentage = safetyPercentage;
            this.riskPercentage = riskPercentage;
            this.classification = classification;
            this.calculatedAt = calculatedAt;
        }
    }

    public static final class PeriodComparison {
        public final boolean available;
        public final double currentAvgSafety;
        public final double previousAvgSafety;
        public final double deltaSafety;
        public final String summary;

        public PeriodComparison(boolean available, double currentAvgSafety,
                                double previousAvgSafety, double deltaSafety, String summary) {
            this.available = available;
            this.currentAvgSafety = currentAvgSafety;
            this.previousAvgSafety = previousAvgSafety;
            this.deltaSafety = deltaSafety;
            this.summary = summary;
        }
    }

    public static final class RiskAlertRecord {
        public final long alertId;
        public final String severity;
        public final int thresholdCrossed;
        public final double currentRisk;
        public final double previousRisk;
        public final String contributorsSummary;
        public final boolean incidentCreated;
        public final Timestamp triggeredAt;

        public RiskAlertRecord(long alertId, String severity, int thresholdCrossed,
                               double currentRisk, double previousRisk,
                               String contributorsSummary, boolean incidentCreated,
                               Timestamp triggeredAt) {
            this.alertId = alertId;
            this.severity = severity;
            this.thresholdCrossed = thresholdCrossed;
            this.currentRisk = currentRisk;
            this.previousRisk = previousRisk;
            this.contributorsSummary = contributorsSummary;
            this.incidentCreated = incidentCreated;
            this.triggeredAt = triggeredAt;
        }
    }

    private NetworkSecurityHistory() {
    }

    /**
     * Non-destructive creation of all five intelligence tables with proper primary keys,
     * foreign keys, and indexes. Safe to call repeatedly on every startup.
     */
    public static void ensureIntelligenceTablesReady(Connection con) throws SQLException {
        try (Statement st = con.createStatement()) {
            st.executeUpdate("""
                CREATE TABLE IF NOT EXISTS network_risk_history (
                    history_id BIGINT NOT NULL AUTO_INCREMENT,
                    safety_percentage DECIMAL(5,2) NOT NULL,
                    risk_percentage DECIMAL(5,2) NOT NULL,
                    classification VARCHAR(30) NOT NULL,
                    data_confidence VARCHAR(30) NOT NULL,
                    previous_safety DECIMAL(5,2) NULL DEFAULT NULL,
                    trend VARCHAR(30) NOT NULL DEFAULT 'FIRST READING',
                    authorized_count INT NOT NULL DEFAULT 0,
                    unauthorized_count INT NOT NULL DEFAULT 0,
                    critical_threats INT NOT NULL DEFAULT 0,
                    esp32_connected TINYINT(1) NOT NULL DEFAULT 0,
                    db_connected TINYINT(1) NOT NULL DEFAULT 1,
                    summary_reason VARCHAR(500) DEFAULT NULL,
                    calculated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (history_id),
                    INDEX idx_nrh_calculated_at (calculated_at),
                    INDEX idx_nrh_classification (classification)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
                """);

            st.executeUpdate("""
                CREATE TABLE IF NOT EXISTS risk_contributors (
                    contributor_id BIGINT NOT NULL AUTO_INCREMENT,
                    history_id BIGINT NOT NULL,
                    indicator_name VARCHAR(80) NOT NULL,
                    weight_percent DECIMAL(5,2) NOT NULL,
                    raw_score DECIMAL(5,2) NOT NULL,
                    weighted_contribution DECIMAL(5,2) NOT NULL,
                    event_count INT NOT NULL DEFAULT 0,
                    reason VARCHAR(400) DEFAULT NULL,
                    PRIMARY KEY (contributor_id),
                    INDEX idx_rc_history_id (history_id),
                    CONSTRAINT fk_rc_history FOREIGN KEY (history_id)
                        REFERENCES network_risk_history(history_id)
                        ON DELETE CASCADE
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
                """);

            st.executeUpdate("""
                CREATE TABLE IF NOT EXISTS device_risk_history (
                    id BIGINT NOT NULL AUTO_INCREMENT,
                    history_id BIGINT NULL DEFAULT NULL,
                    device_id VARCHAR(30) DEFAULT NULL,
                    device_name VARCHAR(120) NOT NULL,
                    ip_address VARCHAR(45) NOT NULL,
                    mac_address VARCHAR(17) DEFAULT NULL,
                    employee_name VARCHAR(120) DEFAULT NULL,
                    authorization_status VARCHAR(30) NOT NULL,
                    risk_percentage DECIMAL(5,2) NOT NULL,
                    trust_percentage DECIMAL(5,2) NOT NULL,
                    classification VARCHAR(30) NOT NULL,
                    recommended_action VARCHAR(255) DEFAULT NULL,
                    reason_details VARCHAR(500) DEFAULT NULL,
                    calculated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (id),
                    INDEX idx_drh_device_time (device_id, calculated_at),
                    INDEX idx_drh_ip_time (ip_address, calculated_at),
                    INDEX idx_drh_history (history_id),
                    CONSTRAINT fk_drh_history FOREIGN KEY (history_id)
                        REFERENCES network_risk_history(history_id)
                        ON DELETE SET NULL
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
                """);

            st.executeUpdate("""
                CREATE TABLE IF NOT EXISTS security_recommendations (
                    rec_id BIGINT NOT NULL AUTO_INCREMENT,
                    history_id BIGINT NULL DEFAULT NULL,
                    priority VARCHAR(20) NOT NULL,
                    category VARCHAR(60) NOT NULL,
                    title VARCHAR(180) NOT NULL,
                    explanation VARCHAR(500) NOT NULL,
                    target_device VARCHAR(120) DEFAULT NULL,
                    status VARCHAR(30) NOT NULL DEFAULT 'OPEN',
                    generated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (rec_id),
                    INDEX idx_sr_generated_priority (generated_at, priority),
                    INDEX idx_sr_history (history_id),
                    CONSTRAINT fk_sr_history FOREIGN KEY (history_id)
                        REFERENCES network_risk_history(history_id)
                        ON DELETE SET NULL
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
                """);

            st.executeUpdate("""
                CREATE TABLE IF NOT EXISTS risk_alert_history (
                    risk_alert_id BIGINT NOT NULL AUTO_INCREMENT,
                    severity VARCHAR(20) NOT NULL,
                    threshold_crossed INT NOT NULL,
                    current_risk DECIMAL(5,2) NOT NULL,
                    previous_risk DECIMAL(5,2) NULL DEFAULT NULL,
                    contributors_summary VARCHAR(500) DEFAULT NULL,
                    incident_created TINYINT(1) NOT NULL DEFAULT 0,
                    triggered_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (risk_alert_id),
                    INDEX idx_rah_triggered_sev (triggered_at, severity)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
                """);
        }
    }

    /**
     * Convenience wrapper opening its own connection if called outside DatabaseConnection.
     */
    public static void ensureIntelligenceTablesReady() {
        try (Connection con = DatabaseConnection.getConnection()) {
            ensureIntelligenceTablesReady(con);
        } catch (SQLException e) {
            AppLogger.error("INTELLIGENCE", "Failed ensuring intelligence MySQL tables", e);
        }
    }

    /**
     * Fetches the most recent stored network safety & risk reading for trend comparison.
     */
    public static PreviousReading getLatestReading() {
        String sql = """
            SELECT safety_percentage, risk_percentage, classification, calculated_at
            FROM network_risk_history
            WHERE classification <> 'INSUFFICIENT DATA'
            ORDER BY history_id DESC
            LIMIT 1
            """;
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            if (rs.next()) {
                return new PreviousReading(
                        rs.getDouble("safety_percentage"),
                        rs.getDouble("risk_percentage"),
                        rs.getString("classification"),
                        rs.getTimestamp("calculated_at")
                );
            }
        } catch (SQLException e) {
            AppLogger.warn("INTELLIGENCE", "Could not fetch previous risk reading: " + e.getMessage());
        }
        return null;
    }

    /**
     * Atomically persists a full intelligence evaluation snapshot (network score,
     * weighted risk contributors, per-device risk history, and generated recommendations)
     * in a single JDBC transaction.
     */
    public static long saveEvaluationSnapshot(
            NetworkSafetyCalculator.SafetyReport safety,
            NetworkRiskEngine.NetworkRiskAssessment assessment,
            List<DeviceRiskEvaluator.DeviceRiskProfile> devices,
            List<SecurityRecommendationEngine.SecurityRecommendation> recommendations) {

        if (safety == null || assessment == null || !assessment.dataAvailable) {
            return -1L;
        }

        String insertHistorySql = """
            INSERT INTO network_risk_history
            (safety_percentage, risk_percentage, classification, data_confidence,
             previous_safety, trend, authorized_count, unauthorized_count,
             critical_threats, esp32_connected, db_connected, summary_reason, calculated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW())
            """;

        String insertContribSql = """
            INSERT INTO risk_contributors
            (history_id, indicator_name, weight_percent, raw_score,
             weighted_contribution, event_count, reason)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """;

        String insertDeviceSql = """
            INSERT INTO device_risk_history
            (history_id, device_id, device_name, ip_address, mac_address, employee_name,
             authorization_status, risk_percentage, trust_percentage, classification,
             recommended_action, reason_details, calculated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW())
            """;

        String insertRecSql = """
            INSERT INTO security_recommendations
            (history_id, priority, category, title, explanation, target_device, status, generated_at)
            VALUES (?, ?, ?, ?, ?, ?, 'OPEN', NOW())
            """;

        try (Connection con = DatabaseConnection.getConnection()) {
            boolean originalAutoCommit = con.getAutoCommit();
            con.setAutoCommit(false);
            try {
                long historyId = -1L;
                try (PreparedStatement ps = con.prepareStatement(insertHistorySql, Statement.RETURN_GENERATED_KEYS)) {
                    ps.setDouble(1, round2(safety.safetyPercentage));
                    ps.setDouble(2, round2(safety.riskPercentage));
                    ps.setString(3, truncate(safety.classification, 30));
                    ps.setString(4, truncate(safety.dataConfidence, 30));
                    if (safety.hasPreviousScore) {
                        ps.setDouble(5, round2(safety.previousSafetyScore));
                    } else {
                        ps.setNull(5, Types.DECIMAL);
                    }
                    ps.setString(6, truncate(safety.trend, 30));
                    ps.setInt(7, assessment.authorizedDeviceCount);
                    ps.setInt(8, assessment.unauthorizedDeviceCount);
                    ps.setInt(9, assessment.unresolvedAlertCount);
                    ps.setBoolean(10, assessment.esp32Connected);
                    ps.setBoolean(11, assessment.databaseConnected);
                    ps.setString(12, truncate(assessment.summaryReason, 500));
                    ps.executeUpdate();

                    try (ResultSet keys = ps.getGeneratedKeys()) {
                        if (keys.next()) {
                            historyId = keys.getLong(1);
                        }
                    }
                }

                if (historyId > 0 && assessment.contributors != null && !assessment.contributors.isEmpty()) {
                    try (PreparedStatement ps = con.prepareStatement(insertContribSql)) {
                        for (NetworkRiskEngine.RiskContributor c : assessment.contributors) {
                            ps.setLong(1, historyId);
                            ps.setString(2, truncate(c.indicatorName, 80));
                            ps.setDouble(3, round2(c.weightPercent));
                            ps.setDouble(4, round2(c.rawScore));
                            ps.setDouble(5, round2(c.weightedContribution));
                            ps.setInt(6, c.eventCount);
                            ps.setString(7, truncate(c.reason, 400));
                            ps.addBatch();
                        }
                        ps.executeBatch();
                    }
                }

                if (historyId > 0 && devices != null && !devices.isEmpty()) {
                    try (PreparedStatement ps = con.prepareStatement(insertDeviceSql)) {
                        for (DeviceRiskEvaluator.DeviceRiskProfile d : devices) {
                            ps.setLong(1, historyId);
                            if (d.deviceId != null && !d.deviceId.isBlank()) {
                                ps.setString(2, truncate(d.deviceId, 30));
                            } else {
                                ps.setNull(2, Types.VARCHAR);
                            }
                            ps.setString(3, truncate(d.deviceName, 120));
                            ps.setString(4, truncate(d.ipAddress, 45));
                            if (d.macAddress != null && !d.macAddress.isBlank() && !"-".equals(d.macAddress)) {
                                ps.setString(5, truncate(d.macAddress, 17));
                            } else {
                                ps.setNull(5, Types.VARCHAR);
                            }
                            ps.setString(6, truncate(d.employeeName, 120));
                            ps.setString(7, truncate(d.authorizationStatus, 30));
                            ps.setDouble(8, round2(d.riskPercentage));
                            ps.setDouble(9, round2(d.trustPercentage));
                            ps.setString(10, truncate(d.classification, 30));
                            ps.setString(11, truncate(d.recommendedAction, 255));
                            ps.setString(12, truncate(d.explanation, 500));
                            ps.addBatch();
                        }
                        ps.executeBatch();
                    }
                }

                if (historyId > 0 && recommendations != null && !recommendations.isEmpty()) {
                    try (PreparedStatement ps = con.prepareStatement(insertRecSql)) {
                        for (SecurityRecommendationEngine.SecurityRecommendation r : recommendations) {
                            ps.setLong(1, historyId);
                            ps.setString(2, truncate(r.priority, 20));
                            ps.setString(3, truncate(r.category, 60));
                            ps.setString(4, truncate(r.title, 180));
                            ps.setString(5, truncate(r.explanation, 500));
                            ps.setString(6, truncate(r.targetDevice, 120));
                            ps.addBatch();
                        }
                        ps.executeBatch();
                    }
                }

                con.commit();
                con.setAutoCommit(originalAutoCommit);
                return historyId;
            } catch (SQLException ex) {
                try {
                    con.rollback();
                    con.setAutoCommit(originalAutoCommit);
                } catch (SQLException ignored) {
                }
                throw ex;
            }
        } catch (SQLException e) {
            AppLogger.error("INTELLIGENCE", "Failed saving intelligence snapshot to MySQL", e);
            return -1L;
        }
    }

    /**
     * Persists a risk threshold escalation alert in risk_alert_history.
     */
    public static long saveRiskAlert(String severity, int thresholdCrossed,
                                     double currentRisk, Double previousRisk,
                                     String contributorsSummary, boolean incidentCreated) {
        String sql = """
            INSERT INTO risk_alert_history
            (severity, threshold_crossed, current_risk, previous_risk,
             contributors_summary, incident_created, triggered_at)
            VALUES (?, ?, ?, ?, ?, ?, NOW())
            """;
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
            ps.setString(1, truncate(severity, 20));
            ps.setInt(2, thresholdCrossed);
            ps.setDouble(3, round2(currentRisk));
            if (previousRisk != null) {
                ps.setDouble(4, round2(previousRisk));
            } else {
                ps.setNull(4, Types.DECIMAL);
            }
            ps.setString(5, truncate(contributorsSummary, 500));
            ps.setBoolean(6, incidentCreated);
            ps.executeUpdate();
            try (ResultSet keys = ps.getGeneratedKeys()) {
                if (keys.next()) {
                    return keys.getLong(1);
                }
            }
        } catch (SQLException e) {
            AppLogger.error("INTELLIGENCE", "Failed saving risk alert history", e);
        }
        return -1L;
    }

    /**
     * Aggregated historical risk & safety trend by Hourly, Daily, Weekly, or Monthly periods.
     */
    public static List<RiskHistoryPoint> getHistoryByPeriod(TimePeriod period) {
        TimePeriod effective = period != null ? period : TimePeriod.HOURLY;
        String sql = switch (effective) {
            case HOURLY -> """
                SELECT DATE_FORMAT(calculated_at, '%m-%d %H:00') AS bucket,
                       ROUND(AVG(safety_percentage), 2) AS avg_safety,
                       ROUND(AVG(risk_percentage), 2) AS avg_risk,
                       MAX(authorized_count) AS auth_cnt,
                       MAX(unauthorized_count) AS unauth_cnt,
                       MAX(critical_threats) AS threats,
                       COUNT(*) AS samples,
                       MAX(calculated_at) AS latest_ts
                FROM network_risk_history
                WHERE calculated_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
                GROUP BY bucket
                ORDER BY latest_ts ASC
                """;
            case DAILY -> """
                SELECT DATE_FORMAT(calculated_at, '%Y-%m-%d') AS bucket,
                       ROUND(AVG(safety_percentage), 2) AS avg_safety,
                       ROUND(AVG(risk_percentage), 2) AS avg_risk,
                       MAX(authorized_count) AS auth_cnt,
                       MAX(unauthorized_count) AS unauth_cnt,
                       MAX(critical_threats) AS threats,
                       COUNT(*) AS samples,
                       MAX(calculated_at) AS latest_ts
                FROM network_risk_history
                WHERE calculated_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)
                GROUP BY bucket
                ORDER BY latest_ts ASC
                """;
            case WEEKLY -> """
                SELECT DATE_FORMAT(calculated_at, '%x-W%v') AS bucket,
                       ROUND(AVG(safety_percentage), 2) AS avg_safety,
                       ROUND(AVG(risk_percentage), 2) AS avg_risk,
                       MAX(authorized_count) AS auth_cnt,
                       MAX(unauthorized_count) AS unauth_cnt,
                       MAX(critical_threats) AS threats,
                       COUNT(*) AS samples,
                       MAX(calculated_at) AS latest_ts
                FROM network_risk_history
                WHERE calculated_at >= DATE_SUB(NOW(), INTERVAL 12 WEEK)
                GROUP BY bucket
                ORDER BY latest_ts ASC
                """;
            case MONTHLY -> """
                SELECT DATE_FORMAT(calculated_at, '%Y-%m') AS bucket,
                       ROUND(AVG(safety_percentage), 2) AS avg_safety,
                       ROUND(AVG(risk_percentage), 2) AS avg_risk,
                       MAX(authorized_count) AS auth_cnt,
                       MAX(unauthorized_count) AS unauth_cnt,
                       MAX(critical_threats) AS threats,
                       COUNT(*) AS samples,
                       MAX(calculated_at) AS latest_ts
                FROM network_risk_history
                WHERE calculated_at >= DATE_SUB(NOW(), INTERVAL 12 MONTH)
                GROUP BY bucket
                ORDER BY latest_ts ASC
                """;
        };

        List<RiskHistoryPoint> points = new ArrayList<>();
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                double risk = rs.getDouble("avg_risk");
                double safety = rs.getDouble("avg_safety");
                points.add(new RiskHistoryPoint(
                        0L,
                        rs.getString("bucket"),
                        safety,
                        risk,
                        NetworkRiskEngine.classifyRisk(risk),
                        "HISTORICAL",
                        "-",
                        rs.getInt("auth_cnt"),
                        rs.getInt("unauth_cnt"),
                        rs.getInt("threats"),
                        rs.getInt("samples"),
                        rs.getTimestamp("latest_ts")
                ));
            }
        } catch (SQLException e) {
            AppLogger.warn("INTELLIGENCE", "Failed loading " + effective + " history: " + e.getMessage());
        }
        return points;
    }

    /**
     * Fetches the most recent raw snapshots from network_risk_history.
     */
    public static List<RiskHistoryPoint> getRecentHistory(int limit) {
        String sql = """
            SELECT history_id, safety_percentage, risk_percentage, classification,
                   data_confidence, trend, authorized_count, unauthorized_count,
                   critical_threats, calculated_at
            FROM network_risk_history
            ORDER BY history_id DESC
            LIMIT ?
            """;
        List<RiskHistoryPoint> list = new ArrayList<>();
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setInt(1, Math.max(1, Math.min(limit, 500)));
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    Timestamp ts = rs.getTimestamp("calculated_at");
                    list.add(new RiskHistoryPoint(
                            rs.getLong("history_id"),
                            ts != null ? ts.toString() : "-",
                            rs.getDouble("safety_percentage"),
                            rs.getDouble("risk_percentage"),
                            rs.getString("classification"),
                            rs.getString("data_confidence"),
                            rs.getString("trend"),
                            rs.getInt("authorized_count"),
                            rs.getInt("unauthorized_count"),
                            rs.getInt("critical_threats"),
                            1,
                            ts
                    ));
                }
            }
        } catch (SQLException e) {
            AppLogger.warn("INTELLIGENCE", "Failed loading recent risk history: " + e.getMessage());
        }
        return list;
    }

    /**
     * Compares average safety in the current window against the immediately preceding window
     * to determine whether network security is improving or degrading over time.
     */
    public static PeriodComparison compareSecurityPeriods(TimePeriod period) {
        TimePeriod effective = period != null ? period : TimePeriod.HOURLY;
        String intervalUnit;
        int windowSize;
        switch (effective) {
            case HOURLY -> { intervalUnit = "HOUR"; windowSize = 1; }
            case DAILY -> { intervalUnit = "DAY"; windowSize = 1; }
            case WEEKLY -> { intervalUnit = "WEEK"; windowSize = 1; }
            case MONTHLY -> { intervalUnit = "MONTH"; windowSize = 1; }
            default -> { intervalUnit = "HOUR"; windowSize = 1; }
        }

        String sql = "SELECT "
                + "AVG(CASE WHEN calculated_at >= DATE_SUB(NOW(), INTERVAL " + windowSize + " " + intervalUnit + ") THEN safety_percentage END) AS cur_avg, "
                + "AVG(CASE WHEN calculated_at < DATE_SUB(NOW(), INTERVAL " + windowSize + " " + intervalUnit + ") "
                + "AND calculated_at >= DATE_SUB(NOW(), INTERVAL " + (windowSize * 2) + " " + intervalUnit + ") THEN safety_percentage END) AS prev_avg "
                + "FROM network_risk_history";

        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            if (rs.next()) {
                double cur = rs.getDouble("cur_avg");
                boolean curNull = rs.wasNull();
                double prev = rs.getDouble("prev_avg");
                boolean prevNull = rs.wasNull();
                if (!curNull && !prevNull) {
                    double delta = round2(cur - prev);
                    String direction = delta > 0.5 ? "IMPROVING" : (delta < -0.5 ? "DEGRADING" : "STABLE");
                    String summary = String.format("%s comparison: %.1f%% vs prior %.1f%% (%+.1f%% %s)",
                            effective.name(), cur, prev, delta, direction);
                    return new PeriodComparison(true, round2(cur), round2(prev), delta, summary);
                } else if (!curNull) {
                    String summary = String.format("%s baseline active (avg safety %.1f%%); awaiting prior period data for comparison.",
                            effective.name(), cur);
                    return new PeriodComparison(false, round2(cur), -1.0, 0.0, summary);
                }
            }
        } catch (SQLException e) {
            AppLogger.warn("INTELLIGENCE", "Period comparison failed: " + e.getMessage());
        }
        return new PeriodComparison(false, -1.0, -1.0, 0.0,
                "Insufficient historical samples for " + effective.name() + " comparison.");
    }

    /**
     * Retrieves recent risk threshold alerts from risk_alert_history.
     */
    public static List<RiskAlertRecord> getRecentRiskAlerts(int limit) {
        String sql = """
            SELECT risk_alert_id, severity, threshold_crossed, current_risk,
                   previous_risk, contributors_summary, incident_created, triggered_at
            FROM risk_alert_history
            ORDER BY risk_alert_id DESC
            LIMIT ?
            """;
        List<RiskAlertRecord> list = new ArrayList<>();
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setInt(1, Math.max(1, Math.min(limit, 300)));
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    double prev = rs.getDouble("previous_risk");
                    if (rs.wasNull()) {
                        prev = -1.0;
                    }
                    list.add(new RiskAlertRecord(
                            rs.getLong("risk_alert_id"),
                            rs.getString("severity"),
                            rs.getInt("threshold_crossed"),
                            rs.getDouble("current_risk"),
                            prev,
                            rs.getString("contributors_summary"),
                            rs.getBoolean("incident_created"),
                            rs.getTimestamp("triggered_at")
                    ));
                }
            }
        } catch (SQLException e) {
            AppLogger.warn("INTELLIGENCE", "Failed loading risk alert history: " + e.getMessage());
        }
        return list;
    }

    private static double round2(double v) {
        return Math.round(v * 100.0) / 100.0;
    }

    private static String truncate(String s, int maxLen) {
        if (s == null) return "";
        return s.length() <= maxLen ? s : s.substring(0, maxLen);
    }
}
