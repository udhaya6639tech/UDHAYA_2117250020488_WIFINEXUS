package com.wifinexus.hotspot;

import com.wifinexus.config.AppLogger;
import com.wifinexus.database.DatabaseConnection;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.sql.Types;
import java.util.ArrayList;
import java.util.List;

/**
 * JDBC Data Access Object for Hotspot Connected Device Sessions & Connection History.
 *
 * Non-destructively manages two MySQL tables:
 *   1. hotspot_client_sessions — latest verified session state, first/last detected timestamps,
 *      disconnection time, reconnection count, and repeated unauthorized attempts.
 *   2. hotspot_connection_events — immutable audit timeline of CONNECTED, RECONNECTED,
 *      DISCONNECTED, UNAUTHORIZED_DETECTED, and REPEAT_UNAUTHORIZED_ATTEMPT events.
 *
 * Never fabricates LIVE status from historical rows: rows loaded on startup from prior
 * sessions are always marked HISTORICAL until confirmed live by an authoritative data source.
 */
public final class DeviceConnectionHistoryDAO {

    public static final class ConnectionEventRecord {
        public final long eventId;
        public final String sessionKey;
        public final String deviceName;
        public final String macAddress;
        public final String ipAddress;
        public final String eventType;
        public final String authorizationStatus;
        public final double riskPercentage;
        public final String dataSource;
        public final String details;
        public final Timestamp eventTime;

        public ConnectionEventRecord(long eventId, String sessionKey, String deviceName,
                                     String macAddress, String ipAddress, String eventType,
                                     String authorizationStatus, double riskPercentage,
                                     String dataSource, String details, Timestamp eventTime) {
            this.eventId = eventId;
            this.sessionKey = sessionKey;
            this.deviceName = deviceName;
            this.macAddress = macAddress;
            this.ipAddress = ipAddress;
            this.eventType = eventType;
            this.authorizationStatus = authorizationStatus;
            this.riskPercentage = riskPercentage;
            this.dataSource = dataSource;
            this.details = details;
            this.eventTime = eventTime;
        }
    }

    private DeviceConnectionHistoryDAO() {
    }

    /**
     * Non-destructive creation of hotspot monitoring tables with primary keys and indexes.
     */
    public static void ensureHotspotTablesReady(Connection con) throws SQLException {
        try (Statement st = con.createStatement()) {
            st.executeUpdate("""
                CREATE TABLE IF NOT EXISTS hotspot_client_sessions (
                    session_key VARCHAR(90) NOT NULL,
                    device_name VARCHAR(120) NOT NULL DEFAULT 'Unknown',
                    mac_address VARCHAR(17) NULL DEFAULT NULL,
                    ip_address VARCHAR(45) NULL DEFAULT NULL,
                    connection_state VARCHAR(20) NOT NULL DEFAULT 'HISTORICAL',
                    registration_status VARCHAR(30) NOT NULL DEFAULT 'IDENTITY_UNVERIFIED',
                    authorization_status VARCHAR(20) NOT NULL DEFAULT 'UNKNOWN',
                    registered_device_id VARCHAR(30) NULL DEFAULT NULL,
                    employee_name VARCHAR(120) NOT NULL DEFAULT 'Unassigned',
                    trust_score DECIMAL(5,2) NOT NULL DEFAULT 0.00,
                    risk_percentage DECIMAL(5,2) NOT NULL DEFAULT 0.00,
                    data_source VARCHAR(100) NOT NULL DEFAULT 'Unavailable',
                    authoritative_source TINYINT(1) NOT NULL DEFAULT 0,
                    first_detected TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    last_detected TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    disconnected_at TIMESTAMP NULL DEFAULT NULL,
                    reconnect_count INT NOT NULL DEFAULT 0,
                    unauthorized_attempts INT NOT NULL DEFAULT 0,
                    enforcement_status VARCHAR(120) NOT NULL DEFAULT 'NOT_APPLICABLE',
                    notes VARCHAR(450) NULL DEFAULT NULL,
                    PRIMARY KEY (session_key),
                    INDEX idx_hcs_state_auth (connection_state, authorization_status),
                    INDEX idx_hcs_mac (mac_address),
                    INDEX idx_hcs_ip (ip_address),
                    INDEX idx_hcs_last_detected (last_detected)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
                """);

            st.executeUpdate("""
                CREATE TABLE IF NOT EXISTS hotspot_connection_events (
                    event_id BIGINT NOT NULL AUTO_INCREMENT,
                    session_key VARCHAR(90) NOT NULL,
                    device_name VARCHAR(120) NOT NULL DEFAULT 'Unknown',
                    mac_address VARCHAR(17) NULL DEFAULT NULL,
                    ip_address VARCHAR(45) NULL DEFAULT NULL,
                    event_type VARCHAR(40) NOT NULL,
                    authorization_status VARCHAR(20) NOT NULL DEFAULT 'UNKNOWN',
                    risk_percentage DECIMAL(5,2) NOT NULL DEFAULT 0.00,
                    data_source VARCHAR(100) NOT NULL DEFAULT 'Unavailable',
                    details VARCHAR(450) NULL DEFAULT NULL,
                    event_time TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (event_id),
                    INDEX idx_hce_session_time (session_key, event_time),
                    INDEX idx_hce_type_time (event_type, event_time)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
                """);
        }
    }

    public static void ensureHotspotTablesReady() {
        try (Connection con = DatabaseConnection.getConnection()) {
            ensureHotspotTablesReady(con);
        } catch (SQLException e) {
            AppLogger.error("HOTSPOT-DB", "Failed ensuring hotspot history tables", e);
        }
    }

    /**
     * Loads previously persisted hotspot client sessions from MySQL.
     * Any previously LIVE row from an earlier application run is explicitly
     * downgraded to HISTORICAL so the app never claims a DB row is LIVE without
     * fresh verification from an authoritative hotspot data source.
     */
    public static List<HotspotClientRepository.HotspotClientRecord> loadHistoricalSessions() {
        List<HotspotClientRepository.HotspotClientRecord> results = new ArrayList<>();
        String sql = """
            SELECT session_key, device_name, mac_address, ip_address, connection_state,
                   registration_status, authorization_status, registered_device_id,
                   employee_name, trust_score, risk_percentage, data_source,
                   authoritative_source, first_detected, last_detected, disconnected_at,
                   reconnect_count, unauthorized_attempts, enforcement_status, notes
            FROM hotspot_client_sessions
            ORDER BY last_detected DESC
            LIMIT 300
            """;
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                String storedState = rs.getString("connection_state");
                // NEVER claim a prior database record is LIVE on load!
                HotspotClientRepository.ConnectionState safeState =
                        "UNKNOWN".equalsIgnoreCase(storedState)
                                ? HotspotClientRepository.ConnectionState.UNKNOWN
                                : HotspotClientRepository.ConnectionState.HISTORICAL;

                results.add(new HotspotClientRepository.HotspotClientRecord(
                        rs.getString("session_key"),
                        rs.getString("device_name"),
                        rs.getString("mac_address"),
                        rs.getString("ip_address"),
                        safeState,
                        rs.getString("registration_status"),
                        rs.getString("authorization_status"),
                        rs.getString("registered_device_id"),
                        rs.getString("employee_name"),
                        rs.getDouble("trust_score"),
                        rs.getDouble("risk_percentage"),
                        rs.getString("data_source"),
                        rs.getBoolean("authoritative_source"),
                        rs.getTimestamp("first_detected"),
                        rs.getTimestamp("last_detected"),
                        rs.getTimestamp("disconnected_at"),
                        rs.getInt("reconnect_count"),
                        rs.getInt("unauthorized_attempts"),
                        rs.getString("enforcement_status"),
                        rs.getString("notes")
                ));
            }
        } catch (SQLException e) {
            AppLogger.warn("HOTSPOT-DB", "Could not load historical hotspot sessions: " + e.getMessage());
        }
        return results;
    }

    /**
     * Upserts a hotspot client session record into MySQL.
     */
    public static boolean upsertClientSession(HotspotClientRepository.HotspotClientRecord rec) {
        if (rec == null || rec.sessionKey == null || rec.sessionKey.isBlank()) {
            return false;
        }
        String sql = """
            INSERT INTO hotspot_client_sessions
            (session_key, device_name, mac_address, ip_address, connection_state,
             registration_status, authorization_status, registered_device_id,
             employee_name, trust_score, risk_percentage, data_source,
             authoritative_source, first_detected, last_detected, disconnected_at,
             reconnect_count, unauthorized_attempts, enforcement_status, notes)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON DUPLICATE KEY UPDATE
                device_name = VALUES(device_name),
                mac_address = COALESCE(VALUES(mac_address), mac_address),
                ip_address = COALESCE(VALUES(ip_address), ip_address),
                connection_state = VALUES(connection_state),
                registration_status = VALUES(registration_status),
                authorization_status = VALUES(authorization_status),
                registered_device_id = VALUES(registered_device_id),
                employee_name = VALUES(employee_name),
                trust_score = VALUES(trust_score),
                risk_percentage = VALUES(risk_percentage),
                data_source = VALUES(data_source),
                authoritative_source = VALUES(authoritative_source),
                last_detected = VALUES(last_detected),
                disconnected_at = VALUES(disconnected_at),
                reconnect_count = VALUES(reconnect_count),
                unauthorized_attempts = VALUES(unauthorized_attempts),
                enforcement_status = VALUES(enforcement_status),
                notes = VALUES(notes)
            """;
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setString(1, truncate(rec.sessionKey, 90));
            ps.setString(2, truncate(nonEmpty(rec.deviceName, "Unknown"), 120));
            setNullableString(ps, 3, validMacOrNull(rec.macAddress), 17);
            setNullableString(ps, 4, validIpOrNull(rec.ipAddress), 45);
            ps.setString(5, rec.connectionState.name());
            ps.setString(6, truncate(nonEmpty(rec.registrationStatus, "IDENTITY_UNVERIFIED"), 30));
            ps.setString(7, truncate(nonEmpty(rec.authorizationStatus, "UNKNOWN"), 20));
            setNullableString(ps, 8, rec.registeredDeviceId, 30);
            ps.setString(9, truncate(nonEmpty(rec.employeeName, "Unassigned"), 120));
            ps.setDouble(10, round2(rec.trustScore));
            ps.setDouble(11, round2(rec.riskPercentage));
            ps.setString(12, truncate(nonEmpty(rec.dataSource, "Unavailable"), 100));
            ps.setBoolean(13, rec.authoritativeSource);
            Timestamp now = new Timestamp(System.currentTimeMillis());
            ps.setTimestamp(14, rec.firstDetected != null ? rec.firstDetected : now);
            ps.setTimestamp(15, rec.lastDetected != null ? rec.lastDetected : now);
            if (rec.disconnectedAt != null) {
                ps.setTimestamp(16, rec.disconnectedAt);
            } else {
                ps.setNull(16, Types.TIMESTAMP);
            }
            ps.setInt(17, Math.max(0, rec.reconnectCount));
            ps.setInt(18, Math.max(0, rec.unauthorizedAttempts));
            ps.setString(19, truncate(nonEmpty(rec.enforcementStatus, "NOT_APPLICABLE"), 120));
            setNullableString(ps, 20, rec.notes, 450);
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            AppLogger.error("HOTSPOT-DB", "Failed upserting hotspot client session " + rec.sessionKey, e);
            return false;
        }
    }

    /**
     * Records an immutable connection/disconnection/unauthorized lifecycle event.
     */
    public static long recordConnectionEvent(String sessionKey, String deviceName,
                                             String macAddress, String ipAddress,
                                             String eventType, String authorizationStatus,
                                             double riskPercentage, String dataSource,
                                             String details) {
        String sql = """
            INSERT INTO hotspot_connection_events
            (session_key, device_name, mac_address, ip_address, event_type,
             authorization_status, risk_percentage, data_source, details, event_time)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NOW())
            """;
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
            ps.setString(1, truncate(nonEmpty(sessionKey, "UNKNOWN"), 90));
            ps.setString(2, truncate(nonEmpty(deviceName, "Unknown"), 120));
            setNullableString(ps, 3, validMacOrNull(macAddress), 17);
            setNullableString(ps, 4, validIpOrNull(ipAddress), 45);
            ps.setString(5, truncate(nonEmpty(eventType, "OBSERVED"), 40));
            ps.setString(6, truncate(nonEmpty(authorizationStatus, "UNKNOWN"), 20));
            ps.setDouble(7, round2(riskPercentage));
            ps.setString(8, truncate(nonEmpty(dataSource, "Unavailable"), 100));
            setNullableString(ps, 9, details, 450);
            ps.executeUpdate();
            try (ResultSet keys = ps.getGeneratedKeys()) {
                if (keys.next()) {
                    return keys.getLong(1);
                }
            }
        } catch (SQLException e) {
            AppLogger.error("HOTSPOT-DB", "Failed recording hotspot event " + eventType + " for " + sessionKey, e);
        }
        return -1L;
    }

    /**
     * Retrieves recent hotspot connection/disconnection/reconnection events from MySQL.
     */
    public static List<ConnectionEventRecord> getRecentEvents(int limit) {
        List<ConnectionEventRecord> events = new ArrayList<>();
        String sql = """
            SELECT event_id, session_key, device_name, mac_address, ip_address,
                   event_type, authorization_status, risk_percentage,
                   data_source, details, event_time
            FROM hotspot_connection_events
            ORDER BY event_id DESC
            LIMIT ?
            """;
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setInt(1, Math.max(1, Math.min(limit, 500)));
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    events.add(new ConnectionEventRecord(
                            rs.getLong("event_id"),
                            rs.getString("session_key"),
                            rs.getString("device_name"),
                            rs.getString("mac_address"),
                            rs.getString("ip_address"),
                            rs.getString("event_type"),
                            rs.getString("authorization_status"),
                            rs.getDouble("risk_percentage"),
                            rs.getString("data_source"),
                            rs.getString("details"),
                            rs.getTimestamp("event_time")
                    ));
                }
            }
        } catch (SQLException e) {
            AppLogger.warn("HOTSPOT-DB", "Failed fetching hotspot connection events: " + e.getMessage());
        }
        return events;
    }

    /**
     * Deletes a test-only session key and its events (used for clean test hygiene).
     */
    public static void deleteSessionByKey(String sessionKey) {
        if (sessionKey == null || sessionKey.isBlank()) return;
        try (Connection con = DatabaseConnection.getConnection()) {
            boolean orig = con.getAutoCommit();
            con.setAutoCommit(false);
            try {
                try (PreparedStatement p1 = con.prepareStatement(
                        "DELETE FROM hotspot_connection_events WHERE session_key = ?")) {
                    p1.setString(1, sessionKey);
                    p1.executeUpdate();
                }
                try (PreparedStatement p2 = con.prepareStatement(
                        "DELETE FROM hotspot_client_sessions WHERE session_key = ?")) {
                    p2.setString(1, sessionKey);
                    p2.executeUpdate();
                }
                con.commit();
            } catch (SQLException ex) {
                con.rollback();
                throw ex;
            } finally {
                con.setAutoCommit(orig);
            }
        } catch (SQLException e) {
            AppLogger.warn("HOTSPOT-DB", "Failed cleaning session " + sessionKey + ": " + e.getMessage());
        }
    }

    private static void setNullableString(PreparedStatement ps, int idx, String value, int maxLen) throws SQLException {
        if (value == null || value.isBlank() || "-".equals(value.trim())) {
            ps.setNull(idx, Types.VARCHAR);
        } else {
            ps.setString(idx, truncate(value.trim(), maxLen));
        }
    }

    private static String validMacOrNull(String mac) {
        if (mac == null) return null;
        String m = mac.trim();
        return m.matches("^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$") ? m.toUpperCase() : null;
    }

    private static String validIpOrNull(String ip) {
        if (ip == null) return null;
        String v = ip.trim();
        return (!v.isEmpty() && !"-".equals(v) && !"Unknown".equalsIgnoreCase(v)) ? v : null;
    }

    private static String nonEmpty(String s, String fallback) {
        return (s != null && !s.isBlank()) ? s.trim() : fallback;
    }

    private static double round2(double v) {
        return Math.round(v * 100.0) / 100.0;
    }

    private static String truncate(String s, int maxLen) {
        if (s == null) return "";
        return s.length() <= maxLen ? s : s.substring(0, maxLen);
    }
}
