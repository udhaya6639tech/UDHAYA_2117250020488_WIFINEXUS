package com.wifinexus.intelligence;

import com.wifinexus.access.AccessControlService;
import com.wifinexus.access.NetworkAccessController;
import com.wifinexus.config.AppConfig;
import com.wifinexus.config.AppLogger;
import com.wifinexus.database.DatabaseConnection;
import com.wifinexus.database.DeviceDAO;
import com.wifinexus.network.BridgeRelayState;
import com.wifinexus.network.NetworkDeviceScanner;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Per-device Risk & Trust Scoring Engine.
 *
 * Evaluates every registered Wi-Fi device in MySQL as well as any unregistered hosts
 * detected on the local Wi-Fi subnet or referenced by open security alerts.
 *
 * Clearly reports the security limitation that IP and MAC addresses alone cannot
 * cryptographically prove hardware identity (e.g., against MAC spoofing).
 */
public final class DeviceRiskEvaluator {

    public static final String IDENTITY_HONESTY_NOTE =
            "Identity Note: Observed via IP/MAC/ARP telemetry; IP and MAC addresses alone cannot cryptographically verify device identity.";

    public static final class DeviceRiskProfile {
        public final String deviceId;
        public final String deviceName;
        public final String ipAddress;
        public final String macAddress;
        public final String deviceType;
        public final String employeeName;
        public final String authorizationStatus;
        public final String connectionStatus;
        public final String enforcementDisplay;
        public final double riskPercentage;
        public final double trustPercentage;
        public final String classification;
        public final int unauthorizedAttempts;
        public final int authFailures;
        public final int suspiciousConnections;
        public final int unresolvedIncidents;
        public final int totalHistoricalAlerts;
        public final int connectionFrequency24h;
        public final String lastSeen;
        public final String recommendedAction;
        public final String explanation;
        public final boolean registered;

        public DeviceRiskProfile(String deviceId, String deviceName, String ipAddress,
                                 String macAddress, String deviceType, String employeeName,
                                 String authorizationStatus, String connectionStatus,
                                 String enforcementDisplay, double riskPercentage,
                                 double trustPercentage, String classification,
                                 int unauthorizedAttempts, int authFailures,
                                 int suspiciousConnections, int unresolvedIncidents,
                                 int totalHistoricalAlerts, int connectionFrequency24h,
                                 String lastSeen, String recommendedAction,
                                 String explanation, boolean registered) {
            this.deviceId = deviceId;
            this.deviceName = deviceName;
            this.ipAddress = ipAddress;
            this.macAddress = macAddress;
            this.deviceType = deviceType;
            this.employeeName = employeeName;
            this.authorizationStatus = authorizationStatus;
            this.connectionStatus = connectionStatus;
            this.enforcementDisplay = enforcementDisplay;
            this.riskPercentage = riskPercentage;
            this.trustPercentage = trustPercentage;
            this.classification = classification;
            this.unauthorizedAttempts = unauthorizedAttempts;
            this.authFailures = authFailures;
            this.suspiciousConnections = suspiciousConnections;
            this.unresolvedIncidents = unresolvedIncidents;
            this.totalHistoricalAlerts = totalHistoricalAlerts;
            this.connectionFrequency24h = connectionFrequency24h;
            this.lastSeen = lastSeen;
            this.recommendedAction = recommendedAction;
            this.explanation = explanation;
            this.registered = registered;
        }
    }

    private DeviceRiskEvaluator() {
    }

    /**
     * Evaluates risk and trust scores for all known devices (registered + detected + alerted).
     */
    public static List<DeviceRiskProfile> evaluateAll(NetworkBehaviourAnalyzer.BehaviourAnalysisReport behaviourReport) {
        List<DeviceRiskProfile> profiles = new ArrayList<>();
        Map<String, DeviceRiskProfile> byIp = new LinkedHashMap<>();
        Map<String, NetworkBehaviourAnalyzer.DeviceBehaviourStats> statsMap =
                behaviourReport != null ? behaviourReport.perIpStats : Map.of();

        NetworkAccessController controller = AccessControlService.getController();
        boolean cloudMode = AppConfig.isCloudMode();
        BridgeRelayState.BridgeTelemetry bridgeTel = (cloudMode && BridgeRelayState.isBridgeOnline())
                ? BridgeRelayState.getLatestTelemetry() : null;
        boolean apSupportsBlocking = (cloudMode && bridgeTel != null)
                ? bridgeTel.apSupportsEnforcement
                : (controller != null && controller.supportsRealEnforcement());

        Map<String, String> employeeById = loadEmployeeNames();
        Map<String, String> deviceEmployeeLink = loadDeviceEmployeeIds();

        // 1. Evaluate all registered devices from MySQL `devices`
        try {
            DeviceDAO dao = new DeviceDAO();
            List<DeviceDAO.DeviceRecord> registeredDevices = dao.getAllDeviceRecords();
            for (DeviceDAO.DeviceRecord rec : registeredDevices) {
                NetworkBehaviourAnalyzer.DeviceBehaviourStats stats = statsMap.get(rec.ipAddress);
                String empId = deviceEmployeeLink.get(rec.deviceId);
                String empName = (empId != null && employeeById.containsKey(empId))
                        ? employeeById.get(empId)
                        : "Unassigned";

                DeviceRiskProfile profile = scoreDevice(
                        rec.deviceId,
                        rec.deviceName,
                        rec.ipAddress,
                        rec.macAddress,
                        rec.deviceType,
                        empName,
                        DeviceDAO.toDisplayAuthorization(rec.authorizationStatus),
                        rec.connectionStatus,
                        resolveEnforcementDisplay(rec.enforcementStatus, apSupportsBlocking),
                        rec.lastSeen,
                        stats,
                        true
                );
                byIp.put(rec.ipAddress, profile);
            }
        } catch (SQLException e) {
            AppLogger.warn("INTELLIGENCE", "DeviceRiskEvaluator could not read devices table: " + e.getMessage());
        }

        // 2. Include unregistered devices discovered in the most recent live Nmap scan
        NetworkDeviceScanner.ScanResult scan = NetworkDeviceScanner.getLastScanResult();
        if (scan != null && scan.detectedDevices != null) {
            for (NetworkDeviceScanner.DetectedDevice d : scan.detectedDevices) {
                if (d.isLocalHost || d.isGateway || d.ipAddress == null) continue;
                if (byIp.containsKey(d.ipAddress)) continue;

                NetworkBehaviourAnalyzer.DeviceBehaviourStats stats = statsMap.get(d.ipAddress);
                String name = (d.hostname != null && !d.hostname.isBlank() && !"-".equals(d.hostname))
                        ? d.hostname
                        : "Unregistered Host (" + d.ipAddress + ")";
                DeviceRiskProfile profile = scoreDevice(
                        "UNREG",
                        name,
                        d.ipAddress,
                        d.macAddress,
                        "Unknown",
                        "Unassigned",
                        "Unregistered",
                        "Detected",
                        apSupportsBlocking ? "READY TO ENFORCE" : "BLOCKING UNAVAILABLE",
                        stats != null ? stats.lastActivity : null,
                        stats,
                        false
                );
                byIp.put(d.ipAddress, profile);
            }
        }

        // 2b. In cloud mode, include unregistered hosts reported by Laptop Bridge Nmap scan
        if (cloudMode) {
            BridgeRelayState.BridgeScanSnapshot bridgeScan = BridgeRelayState.getLatestScanSnapshot();
            if (bridgeScan != null && bridgeScan.hosts != null) {
                for (BridgeRelayState.BridgeScanHost h : bridgeScan.hosts) {
                    if (h.ipAddress == null || h.ipAddress.equals(bridgeScan.localIp)
                            || h.ipAddress.equals(bridgeScan.gatewayIp)) continue;
                    if (byIp.containsKey(h.ipAddress)) continue;

                    NetworkBehaviourAnalyzer.DeviceBehaviourStats stats = statsMap.get(h.ipAddress);
                    String name = (h.hostname != null && !h.hostname.isBlank() && !"-".equals(h.hostname))
                            ? h.hostname
                            : "Unregistered Host (" + h.ipAddress + ")";
                    DeviceRiskProfile profile = scoreDevice(
                            "UNREG",
                            name,
                            h.ipAddress,
                            h.macAddress,
                            "Unknown",
                            "Unassigned",
                            "Unregistered",
                            "Detected (Bridge)",
                            apSupportsBlocking ? "READY TO ENFORCE" : "BLOCKING UNAVAILABLE",
                            stats != null ? stats.lastActivity : null,
                            stats,
                            false
                    );
                    byIp.put(h.ipAddress, profile);
                }
            }
        }

        // 3. Include any IPs with active UNRESOLVED security alerts not already listed
        for (Map.Entry<String, NetworkBehaviourAnalyzer.DeviceBehaviourStats> entry : statsMap.entrySet()) {
            String ip = entry.getKey();
            NetworkBehaviourAnalyzer.DeviceBehaviourStats stats = entry.getValue();
            if (byIp.containsKey(ip) || stats.unresolvedAlerts <= 0) {
                continue;
            }
            DeviceRiskProfile profile = scoreDevice(
                    "ALERT-IP",
                    "Unregistered Alert Source",
                    ip,
                    null,
                    "Unknown",
                    "Unassigned",
                    "Unregistered",
                    "Observed in Alerts",
                    apSupportsBlocking ? "READY TO ENFORCE" : "BLOCKING UNAVAILABLE",
                    stats.lastActivity,
                    stats,
                    false
            );
            byIp.put(ip, profile);
        }

        profiles.addAll(byIp.values());
        // Sort highest-risk devices first
        profiles.sort(Comparator.comparingDouble((DeviceRiskProfile p) -> p.riskPercentage).reversed()
                .thenComparing(p -> p.ipAddress));
        return profiles;
    }

    /**
     * Evaluates a single device by IP (useful for AutomaticDefenseEngine real-time scoring).
     */
    public static DeviceRiskProfile evaluateSingleDevice(String ipAddress, String macAddress, String hostname) {
        NetworkBehaviourAnalyzer.BehaviourAnalysisReport report = NetworkBehaviourAnalyzer.analyze();
        List<DeviceRiskProfile> all = evaluateAll(report);
        for (DeviceRiskProfile p : all) {
            if (p.ipAddress != null && p.ipAddress.equals(ipAddress)) {
                return p;
            }
        }
        NetworkAccessController controller = AccessControlService.getController();
        boolean cloudMode = AppConfig.isCloudMode();
        BridgeRelayState.BridgeTelemetry bridgeTel = (cloudMode && BridgeRelayState.isBridgeOnline())
                ? BridgeRelayState.getLatestTelemetry() : null;
        boolean apSupportsBlocking = (cloudMode && bridgeTel != null)
                ? bridgeTel.apSupportsEnforcement
                : (controller != null && controller.supportsRealEnforcement());
        NetworkBehaviourAnalyzer.DeviceBehaviourStats stats = report.perIpStats.get(ipAddress);
        return scoreDevice(
                "UNREG",
                (hostname != null && !hostname.isBlank()) ? hostname : "Unregistered Host (" + ipAddress + ")",
                ipAddress,
                macAddress,
                "Unknown",
                "Unassigned",
                "Unregistered",
                "Detected",
                apSupportsBlocking ? "READY TO ENFORCE" : "BLOCKING UNAVAILABLE",
                stats != null ? stats.lastActivity : null,
                stats,
                false
        );
    }

    private static DeviceRiskProfile scoreDevice(
            String deviceId, String deviceName, String ipAddress, String macAddress,
            String deviceType, String employeeName, String authDisplay,
            String connStatus, String enforcementDisplay, Timestamp lastSeenTs,
            NetworkBehaviourAnalyzer.DeviceBehaviourStats stats, boolean registered) {

        double risk = 0.0;
        List<String> reasons = new ArrayList<>();

        int unauthAttempts = stats != null ? stats.unauthorizedAttempts24h : 0;
        int unauthTotal = stats != null ? stats.unauthorizedAttemptsTotal : 0;
        int authFailures = stats != null ? stats.authFailures24h : 0;
        int suspiciousConn = stats != null ? stats.suspiciousPatterns24h : 0;
        int openIncidents = stats != null ? stats.unresolvedAlerts : 0;
        int totalAlerts = stats != null ? stats.totalAlerts : 0;
        int connFreq24h = stats != null ? stats.connections24h : 0;

        // 1. Authorization status (0 - 45 points)
        String upperAuth = authDisplay != null ? authDisplay.toUpperCase() : "UNVERIFIED";
        if (upperAuth.contains("UNAUTHORIZED") || upperAuth.contains("BLOCKED")) {
            risk += 45.0;
            reasons.add("Marked UNAUTHORIZED (+45)");
        } else if (upperAuth.contains("UNREGISTERED")) {
            risk += 40.0;
            reasons.add("Unregistered host (+40)");
        } else if (upperAuth.contains("UNVERIFIED")) {
            risk += 22.0;
            reasons.add("Unverified authorization (+22)");
        } else {
            reasons.add("Registered as AUTHORIZED (+0)");
        }

        // 2. Active unresolved security incidents (0 - 25 points)
        if (openIncidents > 0) {
            double incPts = Math.min(25.0, openIncidents * 12.0);
            risk += incPts;
            reasons.add(openIncidents + " unresolved alert(s) (+" + (int) incPts + ")");
        } else if (totalAlerts > 0) {
            double histPts = Math.min(8.0, totalAlerts * 1.5);
            risk += histPts;
            reasons.add(totalAlerts + " historical alert(s) (+" + round1(histPts) + ")");
        }

        // 3. Unauthorized access attempts (0 - 15 points)
        if (unauthAttempts > 0) {
            double attPts = Math.min(15.0, unauthAttempts * 5.0);
            risk += attPts;
            reasons.add(unauthAttempts + " unauthorized attempt(s)/24h (+" + (int) attPts + ")");
        } else if (unauthTotal > 0) {
            double pastPts = Math.min(6.0, unauthTotal * 1.5);
            risk += pastPts;
            reasons.add(unauthTotal + " historical unauthorized attempt(s) (+" + round1(pastPts) + ")");
        }

        // 4. Authentication failures (0 - 10 points)
        if (authFailures > 0) {
            double failPts = Math.min(10.0, authFailures * 4.0);
            risk += failPts;
            reasons.add(authFailures + " auth failure(s)/24h (+" + (int) failPts + ")");
        }

        // 5. Suspicious / abnormal connection patterns (0 - 10 points)
        if (suspiciousConn > 0) {
            double susPts = Math.min(10.0, suspiciousConn * 5.0);
            risk += susPts;
            reasons.add(suspiciousConn + " abnormal behaviour flag(s) (+" + (int) susPts + ")");
        }

        // 6. Identity & ownership completeness (0 - 7 points)
        boolean missingMac = (macAddress == null || macAddress.isBlank() || "-".equals(macAddress));
        if (missingMac) {
            risk += 4.0;
            reasons.add("No MAC address recorded (+4)");
        }
        if (registered && ("Unassigned".equals(employeeName) || employeeName == null || employeeName.isBlank())
                && !"ESP32".equalsIgnoreCase(deviceType) && !"Router".equalsIgnoreCase(deviceType)) {
            risk += 3.0;
            reasons.add("No employee owner assigned (+3)");
        }

        double clampedRisk = round1(Math.max(0.0, Math.min(100.0, risk)));
        double trust = round1(100.0 - clampedRisk);
        String classification = NetworkRiskEngine.classifyRisk(clampedRisk);

        String action = buildRecommendedAction(upperAuth, openIncidents, suspiciousConn, missingMac, employeeName, enforcementDisplay);

        Timestamp effectiveLastSeen = lastSeenTs;
        if (effectiveLastSeen == null && stats != null) {
            effectiveLastSeen = stats.lastActivity;
        }
        String lastSeenText = effectiveLastSeen != null ? effectiveLastSeen.toString() : "Never";

        return new DeviceRiskProfile(
                deviceId != null ? deviceId : "-",
                deviceName != null ? deviceName : "Unknown Device",
                ipAddress != null ? ipAddress : "Unknown",
                !missingMac ? macAddress : "-",
                deviceType != null ? deviceType : "Other",
                employeeName != null ? employeeName : "Unassigned",
                authDisplay,
                connStatus != null ? connStatus : "Offline",
                enforcementDisplay,
                clampedRisk,
                trust,
                classification,
                Math.max(unauthAttempts, unauthTotal),
                authFailures,
                suspiciousConn,
                openIncidents,
                totalAlerts,
                connFreq24h,
                lastSeenText,
                action,
                String.join("; ", reasons),
                registered
        );
    }

    private static String buildRecommendedAction(String upperAuth, int openIncidents,
                                                 int suspiciousConn, boolean missingMac,
                                                 String employeeName, String enforcementDisplay) {
        if (upperAuth.contains("UNAUTHORIZED") || upperAuth.contains("UNREGISTERED") || upperAuth.contains("BLOCKED")) {
            if (enforcementDisplay != null && enforcementDisplay.contains("UNAVAILABLE")) {
                return "Verify ownership; isolate manually on hotspot (AP blocking unavailable) or register & authorize.";
            }
            return "Verify ownership; isolate/block on Access Point or authorize if legitimate.";
        }
        if (openIncidents > 0) {
            return "Investigate and resolve " + openIncidents + " open security alert(s) for this device.";
        }
        if (suspiciousConn > 0) {
            return "Audit recent connection logs for abnormal traffic or off-hours activity.";
        }
        if (missingMac) {
            return "Record verified MAC address to improve local device tracking.";
        }
        if ("Unassigned".equals(employeeName)) {
            return "Assign corporate employee owner for asset accountability.";
        }
        return "No immediate action required; continue normal monitoring.";
    }

    private static String resolveEnforcementDisplay(String status, boolean apSupportsBlocking) {
        if (!apSupportsBlocking) {
            return "BLOCKING UNAVAILABLE (Monitoring Only)";
        }
        if (status == null || status.isBlank()) {
            return "READY";
        }
        return status.replace('_', ' ');
    }

    private static Map<String, String> loadEmployeeNames() {
        Map<String, String> map = new HashMap<>();
        String sql = "SELECT employee_id, name, department FROM employees";
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                String id = rs.getString("employee_id");
                String name = rs.getString("name");
                String dept = rs.getString("department");
                if (id != null && name != null) {
                    map.put(id.trim(), dept != null && !dept.isBlank() ? name + " (" + dept + ")" : name);
                }
            }
        } catch (SQLException ignored) {
        }
        return map;
    }

    private static Map<String, String> loadDeviceEmployeeIds() {
        Map<String, String> map = new HashMap<>();
        String sql = "SELECT device_id, employee_id FROM devices WHERE employee_id IS NOT NULL";
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                String devId = rs.getString("device_id");
                String empId = rs.getString("employee_id");
                if (devId != null && empId != null && !empId.isBlank()) {
                    map.put(devId.trim(), empId.trim());
                }
            }
        } catch (SQLException ignored) {
            // employee_id column is optional on older DBs until ensureSchemaReady runs
        }
        return map;
    }

    private static double round1(double v) {
        return Math.round(v * 10.0) / 10.0;
    }
}
