package com.wifinexus.hotspot;

import com.wifinexus.config.AppLogger;
import com.wifinexus.database.DatabaseConnection;
import com.wifinexus.database.DeviceDAO;
import com.wifinexus.intelligence.DeviceRiskEvaluator;
import com.wifinexus.intelligence.NetworkBehaviourAnalyzer;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Automatic MySQL Registration & Authorization Matcher for Discovered Hotspot Clients.
 *
 * Strict Verification Rules:
 *   - REGISTERED AND APPROVED    -> SAFE
 *   - NOT REGISTERED             -> UNAUTHORIZED
 *   - REGISTERED BUT SUSPENDED   -> SUSPENDED
 *   - PREVIOUSLY BLOCKED         -> BLOCKED
 *   - IDENTITY NOT VERIFIED      -> UNKNOWN
 *
 * Security Principle:
 *   - Do NOT trust MAC addresses alone when reliable device authentication is required
 *     (MAC randomization/spoofing is explicitly noted).
 *   - Even a registered SAFE device with suspicious behaviour or open alerts receives an
 *     appropriate elevated risk score and reduced trust score.
 */
public final class DeviceAuthorizationMatcher {

    public static final String AUTH_SAFE = "SAFE";
    public static final String AUTH_UNAUTHORIZED = "UNAUTHORIZED";
    public static final String AUTH_SUSPENDED = "SUSPENDED";
    public static final String AUTH_BLOCKED = "BLOCKED";
    public static final String AUTH_UNKNOWN = "UNKNOWN";

    public static final String REG_REGISTERED = "REGISTERED";
    public static final String REG_NOT_REGISTERED = "NOT_REGISTERED";
    public static final String REG_IDENTITY_UNVERIFIED = "IDENTITY_UNVERIFIED";

    public static final String MAC_SECURITY_WARNING =
            "Authentication Warning: MAC and IP addresses can be spoofed or randomized (e.g., private Wi-Fi MACs). "
                    + "Do not rely on MAC matching alone where strong cryptographic device authentication (802.1X/TLS) is required.";

    public static final class MatchResult {
        public final String sessionKey;
        public final String deviceName;
        public final String macAddress;
        public final String ipAddress;
        public final String registrationStatus;   // REGISTERED, NOT_REGISTERED, IDENTITY_UNVERIFIED
        public final String authorizationStatus;  // SAFE, UNAUTHORIZED, SUSPENDED, BLOCKED, UNKNOWN
        public final String registeredDeviceId;
        public final String employeeName;
        public final double trustScore;
        public final double riskPercentage;
        public final boolean identityVerified;
        public final String notes;

        public MatchResult(String sessionKey, String deviceName, String macAddress,
                           String ipAddress, String registrationStatus, String authorizationStatus,
                           String registeredDeviceId, String employeeName,
                           double trustScore, double riskPercentage,
                           boolean identityVerified, String notes) {
            this.sessionKey = sessionKey;
            this.deviceName = deviceName;
            this.macAddress = macAddress;
            this.ipAddress = ipAddress;
            this.registrationStatus = registrationStatus;
            this.authorizationStatus = authorizationStatus;
            this.registeredDeviceId = registeredDeviceId;
            this.employeeName = employeeName;
            this.trustScore = trustScore;
            this.riskPercentage = riskPercentage;
            this.identityVerified = identityVerified;
            this.notes = notes;
        }
    }

    public static final class RegistrySnapshot {
        public final List<DeviceDAO.DeviceRecord> allDevices;
        public final Map<String, DeviceDAO.DeviceRecord> byMac;
        public final Map<String, DeviceDAO.DeviceRecord> byIp;
        public final Map<String, String> employeeByDeviceId;
        public final NetworkBehaviourAnalyzer.BehaviourAnalysisReport behaviourReport;
        public final Map<String, DeviceRiskEvaluator.DeviceRiskProfile> riskByIp;
        public final boolean databaseReachable;

        public RegistrySnapshot(List<DeviceDAO.DeviceRecord> allDevices,
                                Map<String, DeviceDAO.DeviceRecord> byMac,
                                Map<String, DeviceDAO.DeviceRecord> byIp,
                                Map<String, String> employeeByDeviceId,
                                NetworkBehaviourAnalyzer.BehaviourAnalysisReport behaviourReport,
                                Map<String, DeviceRiskEvaluator.DeviceRiskProfile> riskByIp,
                                boolean databaseReachable) {
            this.allDevices = allDevices;
            this.byMac = byMac;
            this.byIp = byIp;
            this.employeeByDeviceId = employeeByDeviceId;
            this.behaviourReport = behaviourReport;
            this.riskByIp = riskByIp;
            this.databaseReachable = databaseReachable;
        }
    }

    private DeviceAuthorizationMatcher() {
    }

    /**
     * Loads a fresh snapshot of registered devices, employee associations, and
     * current behaviour/risk telemetry from MySQL for one matching cycle.
     */
    public static RegistrySnapshot loadRegistrySnapshot() {
        Map<String, DeviceDAO.DeviceRecord> byMac = new HashMap<>();
        Map<String, DeviceDAO.DeviceRecord> byIp = new HashMap<>();
        Map<String, String> empByDev = new HashMap<>();
        Map<String, DeviceRiskEvaluator.DeviceRiskProfile> riskByIp = new HashMap<>();

        try {
            DeviceDAO dao = new DeviceDAO();
            List<DeviceDAO.DeviceRecord> devices = dao.getAllDeviceRecords();
            for (DeviceDAO.DeviceRecord d : devices) {
                String normMac = HotspotDeviceDiscoveryService.normalizeValidMac(d.macAddress);
                if (normMac != null) {
                    byMac.put(normMac, d);
                }
                String normIp = HotspotDeviceDiscoveryService.normalizeValidIp(d.ipAddress);
                if (normIp != null) {
                    byIp.put(normIp, d);
                }
            }

            // Load employee ownership mapping
            Map<String, String> empNames = new HashMap<>();
            try (Connection con = DatabaseConnection.getConnection()) {
                try (PreparedStatement ps = con.prepareStatement("SELECT employee_id, name, department FROM employees");
                     ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        String id = rs.getString("employee_id");
                        String name = rs.getString("name");
                        String dept = rs.getString("department");
                        if (id != null && name != null) {
                            empNames.put(id.trim(), (dept != null && !dept.isBlank()) ? name + " (" + dept + ")" : name);
                        }
                    }
                }
                try (PreparedStatement ps = con.prepareStatement(
                        "SELECT device_id, employee_id FROM devices WHERE employee_id IS NOT NULL");
                     ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        String devId = rs.getString("device_id");
                        String empId = rs.getString("employee_id");
                        if (devId != null && empId != null && empNames.containsKey(empId.trim())) {
                            empByDev.put(devId.trim(), empNames.get(empId.trim()));
                        }
                    }
                } catch (SQLException ignored) {
                }
            }

            NetworkBehaviourAnalyzer.BehaviourAnalysisReport behaviour = NetworkBehaviourAnalyzer.analyze();
            List<DeviceRiskEvaluator.DeviceRiskProfile> profiles = DeviceRiskEvaluator.evaluateAll(behaviour);
            for (DeviceRiskEvaluator.DeviceRiskProfile p : profiles) {
                if (p.ipAddress != null) {
                    riskByIp.put(p.ipAddress, p);
                }
            }

            return new RegistrySnapshot(devices, byMac, byIp, empByDev, behaviour, riskByIp, true);
        } catch (SQLException e) {
            AppLogger.error("HOTSPOT-MATCH", "Failed loading device registry from MySQL", e);
            return new RegistrySnapshot(List.of(), byMac, byIp, empByDev, null, riskByIp, false);
        }
    }

    /**
     * Matches one discovered raw hotspot client against MySQL and computes its
     * verified authorization state, risk %, and trust score.
     */
    public static MatchResult match(HotspotDeviceDiscoveryService.RawDiscoveredClient raw,
                                    RegistrySnapshot registry) {

        String normMac = HotspotDeviceDiscoveryService.normalizeValidMac(raw.macAddress);
        String normIp = HotspotDeviceDiscoveryService.normalizeValidIp(raw.ipAddress);
        String sessionKey = buildSessionKey(normMac, normIp, raw.deviceName);
        String displayName = (raw.deviceName != null && !raw.deviceName.isBlank()) ? raw.deviceName.trim() : "Unknown";

        // Rule: If DB is unreachable OR client identity is not verified (no reliable MAC/IP or unverified flag)
        if (registry == null || !registry.databaseReachable || !raw.identityVerified || (normMac == null && normIp == null)) {
            String reason = (registry == null || !registry.databaseReachable)
                    ? "MySQL database unavailable — identity cannot be verified."
                    : "Client identity not verified (missing reliable MAC/IP or non-authoritative telemetry).";
            return new MatchResult(
                    sessionKey, displayName, normMac, normIp,
                    REG_IDENTITY_UNVERIFIED, AUTH_UNKNOWN,
                    null, "Unassigned",
                    35.0, 65.0,
                    false, reason
            );
        }

        // Lookup by MAC first, then IP
        DeviceDAO.DeviceRecord macMatch = normMac != null ? registry.byMac.get(normMac) : null;
        DeviceDAO.DeviceRecord ipMatch = normIp != null ? registry.byIp.get(normIp) : null;

        // Detect MAC/IP conflict (potential spoofing or stale IP reassignment)
        boolean identityConflict = false;
        DeviceDAO.DeviceRecord matched;
        String matchNote;
        if (macMatch != null && ipMatch != null && !macMatch.deviceId.equals(ipMatch.deviceId)) {
            identityConflict = true;
            matched = macMatch;
            matchNote = "Identity conflict: MAC belongs to " + macMatch.deviceId + " while IP is registered to "
                    + ipMatch.deviceId + ". MAC alone cannot be trusted.";
        } else if (macMatch != null) {
            matched = macMatch;
            matchNote = "Matched MySQL device " + matched.deviceId + " by MAC (MAC alone is not cryptographic auth).";
        } else if (ipMatch != null) {
            // If registered device HAS a different stored MAC than observed MAC -> conflict / unverified!
            String storedMac = HotspotDeviceDiscoveryService.normalizeValidMac(ipMatch.macAddress);
            if (normMac != null && storedMac != null && !storedMac.equals(normMac)) {
                identityConflict = true;
                matched = null;
                matchNote = "MAC mismatch on registered IP " + normIp + " (expected " + storedMac + ", saw " + normMac
                        + ") — treated as IDENTITY NOT VERIFIED / suspicious.";
            } else {
                matched = ipMatch;
                matchNote = "Matched MySQL device " + matched.deviceId + " by IP"
                        + (normMac == null ? " (MAC unavailable; identity strength limited)." : ".");
            }
        } else {
            matched = null;
            matchNote = "No matching record in MySQL devices registry.";
        }

        // Behaviour & risk telemetry for this IP
        NetworkBehaviourAnalyzer.DeviceBehaviourStats behavStats =
                (normIp != null && registry.behaviourReport != null)
                        ? registry.behaviourReport.perIpStats.get(normIp) : null;
        DeviceRiskEvaluator.DeviceRiskProfile existingRisk =
                normIp != null ? registry.riskByIp.get(normIp) : null;

        if (identityConflict && matched == null) {
            // MAC mismatch on registered IP -> UNKNOWN / high risk
            double risk = 85.0;
            return new MatchResult(
                    sessionKey, displayName, normMac, normIp,
                    REG_IDENTITY_UNVERIFIED, AUTH_UNKNOWN,
                    null, "Unassigned",
                    round1(100.0 - risk), risk,
                    false, matchNote
            );
        }

        if (matched == null) {
            // NOT REGISTERED -> UNAUTHORIZED
            double risk = computeClientRisk(AUTH_UNAUTHORIZED, false, normMac != null, "Unassigned", behavStats, existingRisk, false);
            return new MatchResult(
                    sessionKey, displayName, normMac, normIp,
                    REG_NOT_REGISTERED, AUTH_UNAUTHORIZED,
                    null, "Unassigned",
                    round1(100.0 - risk), risk,
                    true, matchNote
            );
        }

        // Registered device found — apply exact 5-state rule
        String dbStatus = matched.authorizationStatus != null ? matched.authorizationStatus.trim().toUpperCase(Locale.ROOT) : "UNVERIFIED";
        String authOut;
        if ("AUTHORIZED".equals(dbStatus) || "APPROVED".equals(dbStatus)) {
            authOut = AUTH_SAFE;
        } else if ("SUSPENDED".equals(dbStatus)) {
            authOut = AUTH_SUSPENDED;
        } else if ("BLOCKED".equals(dbStatus)) {
            authOut = AUTH_BLOCKED;
        } else if ("UNAUTHORIZED".equals(dbStatus)) {
            authOut = AUTH_UNAUTHORIZED;
        } else {
            // Registered row marked Unverified -> IDENTITY NOT VERIFIED -> UNKNOWN
            authOut = AUTH_UNKNOWN;
        }

        String empName = registry.employeeByDeviceId.getOrDefault(matched.deviceId, "Unassigned");
        String bestName = (matched.deviceName != null && !matched.deviceName.isBlank()) ? matched.deviceName : displayName;

        // Registered device with suspicious behaviour STILL receives an appropriate risk score
        double risk = computeClientRisk(authOut, true, normMac != null, empName, behavStats, existingRisk, identityConflict);
        double trust = round1(100.0 - risk);

        if (behavStats != null && (behavStats.suspiciousPatterns24h > 0 || behavStats.unresolvedAlerts > 0 || behavStats.authFailures24h > 0)) {
            matchNote += String.format(" Suspicious behaviour telemetry elevated risk to %.1f%%.", risk);
        }

        return new MatchResult(
                sessionKey,
                bestName,
                normMac != null ? normMac : HotspotDeviceDiscoveryService.normalizeValidMac(matched.macAddress),
                normIp != null ? normIp : matched.ipAddress,
                REG_REGISTERED,
                authOut,
                matched.deviceId,
                empName,
                trust,
                risk,
                !AUTH_UNKNOWN.equals(authOut),
                matchNote
        );
    }

    private static double computeClientRisk(String authOut, boolean registered, boolean hasMac,
                                            String employeeName,
                                            NetworkBehaviourAnalyzer.DeviceBehaviourStats stats,
                                            DeviceRiskEvaluator.DeviceRiskProfile existingRisk,
                                            boolean identityConflict) {
        double base = switch (authOut) {
            case AUTH_SAFE -> 0.0;
            case AUTH_SUSPENDED -> 58.0;
            case AUTH_BLOCKED -> 80.0;
            case AUTH_UNAUTHORIZED -> 65.0;
            default -> 50.0; // UNKNOWN
        };

        if (identityConflict) {
            base += 25.0;
        }
        if (!hasMac) {
            base += 8.0;
        }
        if (registered && "Unassigned".equals(employeeName)) {
            base += 3.0;
        }

        // Factor in real suspicious behaviour, open alerts, auth failures, unauthorized attempts
        if (stats != null) {
            if (stats.unresolvedAlerts > 0) {
                base += Math.min(25.0, stats.unresolvedAlerts * 12.0);
            }
            if (stats.unauthorizedAttempts24h > 0) {
                base += Math.min(18.0, stats.unauthorizedAttempts24h * 6.0);
            }
            if (stats.authFailures24h > 0) {
                base += Math.min(15.0, stats.authFailures24h * 5.0);
            }
            if (stats.suspiciousPatterns24h > 0) {
                base += Math.min(18.0, stats.suspiciousPatterns24h * 8.0);
            }
        }

        // Ensure consistency with existing DeviceRiskEvaluator if higher behavioural risk was observed
        if (existingRisk != null && AUTH_SAFE.equals(authOut)) {
            base = Math.max(base, existingRisk.riskPercentage);
        }

        return round1(Math.max(0.0, Math.min(100.0, base)));
    }

    public static String buildSessionKey(String normMac, String normIp, String fallbackName) {
        if (normMac != null && !normMac.isBlank()) {
            return "MAC:" + normMac.toUpperCase(Locale.ROOT);
        }
        if (normIp != null && !normIp.isBlank()) {
            return "IP:" + normIp.trim();
        }
        String safe = (fallbackName != null && !fallbackName.isBlank())
                ? fallbackName.trim().toUpperCase(Locale.ROOT).replaceAll("[^A-Z0-9_-]", "_")
                : "UNKNOWN";
        return "UNVERIFIED:" + safe;
    }

    private static double round1(double v) {
        return Math.round(v * 10.0) / 10.0;
    }
}
