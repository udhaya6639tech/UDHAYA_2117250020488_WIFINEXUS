package com.wifinexus.database;

import com.wifinexus.config.AppLogger;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.util.ArrayList;
import java.util.List;

/**
 * Records access point metadata (without passwords) and every bidirectional
 * network access enforcement action in MySQL.
 */
public class EnforcementAuditDAO {

    public static void recordAccessPointState(String apName, String apType, String ssid,
                                              String gatewayIp, String managementHost,
                                              String enforcementMode, boolean supportsEnforcement,
                                              String notes) {
        String checkSql = "SELECT ap_id FROM access_point_config ORDER BY ap_id ASC LIMIT 1";
        String insertSql = """
            INSERT INTO access_point_config
            (ap_name, ap_type, ssid, gateway_ip, management_host, enforcement_mode, supports_enforcement, notes)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """;
        String updateSql = """
            UPDATE access_point_config
            SET ap_name = ?, ap_type = ?, ssid = ?, gateway_ip = ?, management_host = ?,
                enforcement_mode = ?, supports_enforcement = ?, notes = ?, updated_at = NOW()
            WHERE ap_id = ?
            """;

        try (Connection con = DatabaseConnection.getConnection()) {
            Integer existingId = null;
            try (PreparedStatement ps = con.prepareStatement(checkSql);
                 ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    existingId = rs.getInt(1);
                }
            }

            if (existingId == null) {
                try (PreparedStatement ps = con.prepareStatement(insertSql)) {
                    bindApParams(ps, apName, apType, ssid, gatewayIp, managementHost,
                            enforcementMode, supportsEnforcement, notes);
                    ps.executeUpdate();
                }
            } else {
                try (PreparedStatement ps = con.prepareStatement(updateSql)) {
                    bindApParams(ps, apName, apType, ssid, gatewayIp, managementHost,
                            enforcementMode, supportsEnforcement, notes);
                    ps.setInt(9, existingId);
                    ps.executeUpdate();
                }
            }
        } catch (SQLException e) {
            AppLogger.warn("ACCESS-DB", "Could not persist access_point_config: " + e.getMessage());
        }
    }

    private static void bindApParams(PreparedStatement ps, String apName, String apType,
                                     String ssid, String gatewayIp, String managementHost,
                                     String enforcementMode, boolean supportsEnforcement,
                                     String notes) throws SQLException {
        ps.setString(1, truncate(apName, 100));
        ps.setString(2, truncate(apType, 40));
        ps.setString(3, truncate(ssid, 64));
        ps.setString(4, truncate(gatewayIp, 45));
        ps.setString(5, truncate(managementHost, 100));
        ps.setString(6, truncate(enforcementMode, 40));
        ps.setInt(7, supportsEnforcement ? 1 : 0);
        ps.setString(8, truncate(notes, 255));
    }

    public static void logEnforcementEvent(String deviceId, String deviceIp, String macAddress,
                                           String requestedAction, String enforcementMode,
                                           String enforcementStatus, String apResponse,
                                           String errorDetails, String actor) {
        String sql = """
            INSERT INTO enforcement_audit_logs
            (device_id, device_ip, mac_address, requested_action, enforcement_mode,
             enforcement_status, ap_response, error_details, actor)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """;

        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql)) {
            if (deviceId != null && !deviceId.isBlank()) {
                ps.setString(1, truncate(deviceId, 20));
            } else {
                ps.setNull(1, Types.VARCHAR);
            }
            ps.setString(2, truncate(deviceIp != null ? deviceIp : "UNKNOWN", 45));
            if (macAddress != null && !macAddress.isBlank()) {
                ps.setString(3, truncate(macAddress, 17));
            } else {
                ps.setNull(3, Types.VARCHAR);
            }
            ps.setString(4, truncate(requestedAction, 30));
            ps.setString(5, truncate(enforcementMode, 40));
            ps.setString(6, truncate(enforcementStatus, 30));
            if (apResponse != null && !apResponse.isBlank()) {
                ps.setString(7, truncate(apResponse, 255));
            } else {
                ps.setNull(7, Types.VARCHAR);
            }
            if (errorDetails != null && !errorDetails.isBlank()) {
                ps.setString(8, truncate(errorDetails, 255));
            } else {
                ps.setNull(8, Types.VARCHAR);
            }
            ps.setString(9, truncate(actor != null && !actor.isBlank() ? actor : "system", 50));
            ps.executeUpdate();
        } catch (SQLException e) {
            AppLogger.error("ACCESS-DB", "Failed saving enforcement_audit_logs entry", e);
        }
    }

    public static List<Object[]> getRecentEnforcementLogs(int limit) throws SQLException {
        List<Object[]> rows = new ArrayList<>();
        String sql = """
            SELECT audit_id, device_id, device_ip, mac_address, requested_action,
                   enforcement_mode, enforcement_status, ap_response, error_details, actor, event_time
            FROM enforcement_audit_logs
            ORDER BY audit_id DESC
            LIMIT ?
            """;
        try (Connection con = DatabaseConnection.getConnection();
             PreparedStatement ps = con.prepareStatement(sql)) {
            ps.setInt(1, Math.max(1, limit));
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    rows.add(new Object[]{
                            rs.getInt("audit_id"),
                            rs.getString("device_id") != null ? rs.getString("device_id") : "-",
                            rs.getString("device_ip"),
                            rs.getString("mac_address") != null ? rs.getString("mac_address") : "-",
                            rs.getString("requested_action"),
                            rs.getString("enforcement_mode"),
                            rs.getString("enforcement_status"),
                            rs.getString("ap_response") != null ? rs.getString("ap_response") : "-",
                            rs.getString("error_details") != null ? rs.getString("error_details") : "-",
                            rs.getString("actor"),
                            rs.getTimestamp("event_time")
                    });
                }
            }
        }
        return rows;
    }

    private static String truncate(String s, int maxLen) {
        if (s == null) return null;
        return s.length() <= maxLen ? s : s.substring(0, maxLen - 3) + "...";
    }
}
