package com.wifinexus.soc;

import com.wifinexus.access.AccessControlService;
import com.wifinexus.access.NetworkAccessController;
import com.wifinexus.config.AppLogger;
import com.wifinexus.database.DatabaseConnection;
import com.wifinexus.database.DeviceDAO;
import com.wifinexus.database.EmployeeDAO;
import com.wifinexus.database.SecurityAlertManager;
import com.wifinexus.database.ServerSecurityMonitor;
import com.wifinexus.network.NetworkDeviceScanner;
import com.wifinexus.network.WifinexusTcpServer;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Real-data aggregator for the Phase 1 Enterprise SOC Dashboard.
 * Reads strictly from live MySQL tables, WifinexusTcpServer, AccessControlService,
 * and NetworkDeviceScanner — never fabricates metrics or counts.
 */
public final class SocOverviewService {

    public static final class DailyPoint {
        public final String label;
        public final int count;

        public DailyPoint(String label, int count) {
            this.label = label;
            this.count = count;
        }
    }

    public static final class OverviewSnapshot {
        public int totalDevices;
        public int authorizedDevices;
        public int unauthorizedDevices;
        public int onlineDevices;
        public int offlineDevices;
        public int totalEmployees;
        public int totalAlerts;
        public int openAlerts;
        public int resolvedAlerts;
        public int criticalThreats;
        public int unauthorizedAttempts;
        public int totalConnectionLogs;

        public boolean dbConnected;
        public long dbLatencyMs;
        public String dbVersion = "Unavailable";
        public String dbCatalog = "wifinexus";

        public boolean tcpRunning;
        public int tcpPort;
        public boolean esp32Connected;
        public String esp32Ip = "";
        public String lastHeartbeat = "Never";
        public String lastCommand = "None";

        public boolean globalSafe;
        public String globalSummary = "";
        public String apAdapter = "";
        public String apMode = "MONITORING_ONLY";
        public boolean apSupportsEnforcement;
        public String apSummary = "";

        public int postureScore;
        public String postureGrade = "N/A";
        public String postureExplanation = "";

        public NetworkDeviceScanner.NetworkContext netContext;
        public List<Object[]> recentAlerts = List.of();
        public List<DailyPoint> alertTrend7Days = List.of();
        public Map<String, Integer> tableCounts = Map.of();
    }

    private static final DeviceDAO deviceDAO = new DeviceDAO();
    private static final EmployeeDAO employeeDAO = new EmployeeDAO();

    private SocOverviewService() {
    }

    public static OverviewSnapshot collectOverview() {
        OverviewSnapshot s = new OverviewSnapshot();

        DatabaseConnection.DatabaseHealth db = DatabaseConnection.testConnection();
        s.dbConnected = db.connected;
        s.dbLatencyMs = db.latencyMs;
        s.dbVersion = db.serverVersion;
        s.dbCatalog = db.catalog;

        s.tcpRunning = WifinexusTcpServer.isRunning();
        s.tcpPort = WifinexusTcpServer.getPort();
        s.esp32Connected = WifinexusTcpServer.isEsp32Connected();
        s.esp32Ip = WifinexusTcpServer.getConnectedEsp32Ip() != null ? WifinexusTcpServer.getConnectedEsp32Ip() : "";
        s.lastHeartbeat = WifinexusTcpServer.getLastHeartbeatTime();
        s.lastCommand = WifinexusTcpServer.getLastCommandSent();

        NetworkAccessController ctrl = AccessControlService.getController();
        s.apAdapter = ctrl.getAdapterName();
        s.apMode = ctrl.getMode().name();
        s.apSupportsEnforcement = ctrl.supportsRealEnforcement();
        s.apSummary = ctrl.getAccessPointSummary();

        AccessControlService.GlobalSecurityState gs = AccessControlService.getGlobalSecurityState();
        s.globalSafe = gs.safe;
        s.globalSummary = gs.summary;

        try {
            s.netContext = NetworkDeviceScanner.detectNetworkContext("auto");
        } catch (Exception e) {
            AppLogger.warn("SOC-OVERVIEW", "Could not detect network context: " + e.getMessage());
        }

        if (db.connected) {
            try {
                List<DeviceDAO.DeviceRecord> devs = deviceDAO.getAllDeviceRecords();
                s.totalDevices = devs.size();
                for (DeviceDAO.DeviceRecord d : devs) {
                    if (DeviceDAO.isUnauthorizedStatus(d.authorizationStatus)) {
                        s.unauthorizedDevices++;
                    } else if ("Authorized".equalsIgnoreCase(d.authorizationStatus)) {
                        s.authorizedDevices++;
                    }
                    if ("Online".equalsIgnoreCase(d.connectionStatus)) {
                        s.onlineDevices++;
                    } else {
                        s.offlineDevices++;
                    }
                }
                s.totalEmployees = employeeDAO.getAllEmployees().size();
                s.tableCounts = DatabaseConnection.getTableRowCounts();
                s.totalConnectionLogs = ServerSecurityMonitor.getTotalLogCount();
                s.unauthorizedAttempts = ServerSecurityMonitor.getUnauthorizedCount();

                queryAlertMetrics(s);
                s.recentAlerts = SecurityAlertManager.getAlerts("ALL", 12);
                s.alertTrend7Days = queryAlertTrend7Days();
            } catch (Exception e) {
                AppLogger.error("SOC-OVERVIEW", "Error collecting live overview metrics", e);
            }
        }

        computePostureScore(s);
        return s;
    }

    private static void queryAlertMetrics(OverviewSnapshot s) throws SQLException {
        String sql = """
            SELECT
                COUNT(*) AS total_cnt,
                SUM(CASE WHEN status = 'Unresolved' THEN 1 ELSE 0 END) AS open_cnt,
                SUM(CASE WHEN status = 'Resolved' THEN 1 ELSE 0 END) AS resolved_cnt,
                SUM(CASE WHEN status = 'Unresolved'
                          AND (UPPER(alert_type) LIKE '%UNAUTHORIZED%' OR UPPER(alert_type) LIKE '%CRITICAL%' OR UPPER(alert_type) LIKE '%BLOCKED%')
                         THEN 1 ELSE 0 END) AS crit_cnt
            FROM security_alerts
            """;
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            if (rs.next()) {
                s.totalAlerts = rs.getInt("total_cnt");
                s.openAlerts = rs.getInt("open_cnt");
                s.resolvedAlerts = rs.getInt("resolved_cnt");
                s.criticalThreats = rs.getInt("crit_cnt");
            }
        }
    }

    private static List<DailyPoint> queryAlertTrend7Days() {
        Map<LocalDate, Integer> buckets = new LinkedHashMap<>();
        LocalDate today = LocalDate.now();
        for (int i = 6; i >= 0; i--) {
            buckets.put(today.minusDays(i), 0);
        }
        String sql = """
            SELECT DATE(alert_time) AS d, COUNT(*) AS cnt
            FROM security_alerts
            WHERE alert_time >= DATE_SUB(CURDATE(), INTERVAL 6 DAY)
            GROUP BY DATE(alert_time)
            ORDER BY d ASC
            """;
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                java.sql.Date sqlDate = rs.getDate("d");
                if (sqlDate != null) {
                    LocalDate ld = sqlDate.toLocalDate();
                    if (buckets.containsKey(ld)) {
                        buckets.put(ld, rs.getInt("cnt"));
                    }
                }
            }
        } catch (SQLException e) {
            AppLogger.warn("SOC-OVERVIEW", "Failed querying 7-day alert trend: " + e.getMessage());
        }

        DateTimeFormatter fmt = DateTimeFormatter.ofPattern("MM-dd");
        List<DailyPoint> points = new ArrayList<>();
        for (Map.Entry<LocalDate, Integer> entry : buckets.entrySet()) {
            points.add(new DailyPoint(entry.getKey().format(fmt), entry.getValue()));
        }
        return points;
    }

    private static void computePostureScore(OverviewSnapshot s) {
        if (!s.dbConnected) {
            s.postureScore = 0;
            s.postureGrade = "CRITICAL";
            s.postureExplanation = "MySQL database unreachable — security posture cannot be verified.";
            return;
        }
        int score = 100;
        List<String> factors = new ArrayList<>();

        if (s.unauthorizedDevices > 0) {
            int pen = Math.min(40, s.unauthorizedDevices * 20);
            score -= pen;
            factors.add("-" + pen + " (" + s.unauthorizedDevices + " unauthorized device(s))");
        }
        if (s.openAlerts > 0) {
            int pen = Math.min(35, s.openAlerts * 10);
            score -= pen;
            factors.add("-" + pen + " (" + s.openAlerts + " unresolved alert(s))");
        }
        if (!s.tcpRunning) {
            score -= 10;
            factors.add("-10 (ESP32 TCP server stopped)");
        } else if (!s.esp32Connected) {
            score -= 5;
            factors.add("-5 (ESP32 hardware offline)");
        }
        if (!s.apSupportsEnforcement) {
            score -= 5;
            factors.add("-5 (AP in monitoring-only mode)");
        }

        s.postureScore = Math.max(0, Math.min(100, score));
        if (s.postureScore >= 90) {
            s.postureGrade = "STRONG";
        } else if (s.postureScore >= 75) {
            s.postureGrade = "GOOD";
        } else if (s.postureScore >= 50) {
            s.postureGrade = "ELEVATED RISK";
        } else {
            s.postureGrade = "CRITICAL";
        }
        s.postureExplanation = factors.isEmpty()
                ? "100/100 — Zero unauthorized devices, zero open alerts, and hardware monitoring active."
                : "Score breakdown from 100: " + String.join(", ", factors);
    }
}
