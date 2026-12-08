package com.wifinexus.database;

import com.wifinexus.config.AppLogger;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

public class SecurityAlertManager {

    public static boolean generateAlert(
            String deviceIP,
            String alertType,
            String description) {

        String sql = """
            INSERT INTO security_alerts
            (device_ip, alert_type, description, status)
            VALUES (?, ?, ?, 'Unresolved')
            """;

        try (Connection connection = DatabaseConnection.getConnection();
             PreparedStatement statement = connection.prepareStatement(sql)) {

            statement.setString(1, deviceIP == null ? "UNKNOWN" : deviceIP.trim());
            statement.setString(2, alertType == null ? "SECURITY ALERT" : alertType.trim());
            statement.setString(3, description == null ? "" : description.trim());

            int rows = statement.executeUpdate();
            if (rows > 0) {
                AppLogger.security("ALERTS", "Alert created [" + alertType + "] for " + deviceIP + ": " + description);
                return true;
            }
        } catch (SQLException e) {
            AppLogger.error("ALERTS", "Failed to save security alert for " + deviceIP, e);
        }
        return false;
    }

    /**
     * Generates a new alert only if there is no existing Unresolved alert
     * for the same device IP and alert type, preventing duplicate alert floods.
     */
    public static boolean generateAlertIfNotDuplicate(
            String deviceIP,
            String alertType,
            String description) {

        String cleanIp = deviceIP == null ? "UNKNOWN" : deviceIP.trim();
        String cleanType = alertType == null ? "SECURITY ALERT" : alertType.trim();

        String checkSql = """
            SELECT COUNT(*) FROM security_alerts
            WHERE device_ip = ? AND alert_type = ? AND status = 'Unresolved'
            """;

        try (Connection connection = DatabaseConnection.getConnection();
             PreparedStatement checkPs = connection.prepareStatement(checkSql)) {
            checkPs.setString(1, cleanIp);
            checkPs.setString(2, cleanType);
            try (ResultSet rs = checkPs.executeQuery()) {
                if (rs.next() && rs.getInt(1) > 0) {
                    return false;
                }
            }
        } catch (SQLException e) {
            AppLogger.error("ALERTS", "Duplicate alert check failed for " + cleanIp, e);
        }

        return generateAlert(cleanIp, cleanType, description);
    }

    public static boolean resolveAlert(int alertId, String resolvedBy) throws SQLException {
        String lookupSql = "SELECT device_ip, alert_type FROM security_alerts WHERE alert_id = ?";
        String sql = """
            UPDATE security_alerts
            SET status = 'Resolved', resolved_at = NOW(), resolved_by = ?
            WHERE alert_id = ?
            """;
        String dupSql = """
            UPDATE security_alerts
            SET status = 'Resolved', resolved_at = NOW(), resolved_by = ?
            WHERE device_ip = ? AND alert_type = ? AND status = 'Unresolved'
            """;
        String resolvedIp = null;
        String resolvedType = null;
        String actor = resolvedBy == null ? "admin" : resolvedBy;
        try (Connection connection = DatabaseConnection.getConnection()) {
            try (PreparedStatement lookup = connection.prepareStatement(lookupSql)) {
                lookup.setInt(1, alertId);
                try (ResultSet rs = lookup.executeQuery()) {
                    if (rs.next()) {
                        resolvedIp = rs.getString("device_ip");
                        resolvedType = rs.getString("alert_type");
                    }
                }
            }
            try (PreparedStatement statement = connection.prepareStatement(sql)) {
                statement.setString(1, actor);
                statement.setInt(2, alertId);
                boolean updated = statement.executeUpdate() > 0;
                if (updated) {
                    if (resolvedIp != null && !resolvedIp.isBlank()) {
                        if (resolvedType != null && !resolvedType.isBlank()) {
                            try (PreparedStatement dupPs = connection.prepareStatement(dupSql)) {
                                dupPs.setString(1, actor);
                                dupPs.setString(2, resolvedIp);
                                dupPs.setString(3, resolvedType);
                                dupPs.executeUpdate();
                            }
                        }
                        com.wifinexus.network.NetworkDeviceScanner.acknowledgeResolvedIp(resolvedIp);
                    }
                    com.wifinexus.access.AccessControlService.evaluateAndSyncEsp32State(
                            "Resolved alert #" + alertId + (resolvedIp != null ? " (" + resolvedIp + ")" : ""));
                    AppLogger.security("ALERTS", "Alert #" + alertId + " marked Resolved by " + actor);
                }
                return updated;
            }
        }
    }

    public static int resolveAllUnresolved(String resolvedBy) throws SQLException {
        String lookupSql = "SELECT DISTINCT device_ip FROM security_alerts WHERE status = 'Unresolved'";
        String sql = """
            UPDATE security_alerts
            SET status = 'Resolved', resolved_at = NOW(), resolved_by = ?
            WHERE status = 'Unresolved'
            """;
        List<String> resolvedIps = new ArrayList<>();
        String actor = resolvedBy == null ? "admin" : resolvedBy;
        try (Connection connection = DatabaseConnection.getConnection()) {
            try (PreparedStatement lookup = connection.prepareStatement(lookupSql);
                 ResultSet rs = lookup.executeQuery()) {
                while (rs.next()) {
                    String ip = rs.getString("device_ip");
                    if (ip != null && !ip.isBlank()) {
                        resolvedIps.add(ip);
                    }
                }
            }
            try (PreparedStatement statement = connection.prepareStatement(sql)) {
                statement.setString(1, actor);
                int count = statement.executeUpdate();
                for (String ip : resolvedIps) {
                    com.wifinexus.network.NetworkDeviceScanner.acknowledgeResolvedIp(ip);
                }
                com.wifinexus.access.AccessControlService.evaluateAndSyncEsp32State(
                        "Resolved all (" + count + ") open alert(s)");
                if (count > 0) {
                    AppLogger.security("ALERTS", "Resolved " + count + " open security alert(s) by " + actor);
                }
                return count;
            }
        }
    }

    public static int resolveAlertsForIp(String deviceIP, String resolvedBy) throws SQLException {
        String sql = """
            UPDATE security_alerts
            SET status = 'Resolved', resolved_at = NOW(), resolved_by = ?
            WHERE device_ip = ? AND status = 'Unresolved'
            """;
        try (Connection connection = DatabaseConnection.getConnection();
             PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setString(1, resolvedBy == null ? "admin" : resolvedBy);
            statement.setString(2, deviceIP.trim());
            return statement.executeUpdate();
        }
    }

    public static int getUnresolvedAlertCount() throws SQLException {
        String sql = "SELECT COUNT(*) FROM security_alerts WHERE status = 'Unresolved'";
        try (Connection connection = DatabaseConnection.getConnection();
             PreparedStatement statement = connection.prepareStatement(sql);
             ResultSet rs = statement.executeQuery()) {
            return rs.next() ? rs.getInt(1) : 0;
        }
    }

    /**
     * Counts unresolved alerts generated by real device detection / security incidents
     * (excluding manual admin test alerts triggered via ESP32 Controls).
     */
    public static int getUnresolvedNonManualAlertCount() throws SQLException {
        String sql = """
            SELECT COUNT(*) FROM security_alerts
            WHERE status = 'Unresolved'
              AND UPPER(COALESCE(alert_type, '')) <> 'MANUAL TEST ALERT'
            """;
        try (Connection connection = DatabaseConnection.getConnection();
             PreparedStatement statement = connection.prepareStatement(sql);
             ResultSet rs = statement.executeQuery()) {
            return rs.next() ? rs.getInt(1) : 0;
        }
    }

    /**
     * Resolves open MANUAL TEST ALERT entries when an admin manually clicks SAFE
     * (only called after verifying zero real device/security alerts are open).
     */
    public static int resolveManualTestAlerts(String resolvedBy) throws SQLException {
        String sql = """
            UPDATE security_alerts
            SET status = 'Resolved', resolved_at = NOW(), resolved_by = ?
            WHERE status = 'Unresolved'
              AND UPPER(COALESCE(alert_type, '')) = 'MANUAL TEST ALERT'
            """;
        String actor = resolvedBy == null ? "admin" : resolvedBy;
        try (Connection connection = DatabaseConnection.getConnection();
             PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setString(1, actor);
            int count = statement.executeUpdate();
            if (count > 0) {
                AppLogger.security("ALERTS", "Resolved " + count + " manual test alert(s) via manual SAFE by " + actor);
            }
            return count;
        }
    }

    public static List<Object[]> getAlerts(String statusFilter, int limit) throws SQLException {
        List<Object[]> rows = new ArrayList<>();
        boolean filterApplied = statusFilter != null && !"ALL".equalsIgnoreCase(statusFilter);
        String sql = filterApplied
                ? """
                  SELECT alert_id, device_ip, alert_type, description, alert_time, status, resolved_by
                  FROM security_alerts
                  WHERE status = ?
                  ORDER BY alert_id DESC
                  LIMIT ?
                  """
                : """
                  SELECT alert_id, device_ip, alert_type, description, alert_time, status, resolved_by
                  FROM security_alerts
                  ORDER BY alert_id DESC
                  LIMIT ?
                  """;

        try (Connection connection = DatabaseConnection.getConnection();
             PreparedStatement statement = connection.prepareStatement(sql)) {
            if (filterApplied) {
                statement.setString(1, statusFilter);
                statement.setInt(2, limit);
            } else {
                statement.setInt(1, limit);
            }

            try (ResultSet rs = statement.executeQuery()) {
                while (rs.next()) {
                    rows.add(new Object[]{
                            rs.getInt("alert_id"),
                            rs.getString("device_ip"),
                            rs.getString("alert_type"),
                            rs.getString("description"),
                            rs.getTimestamp("alert_time"),
                            rs.getString("status"),
                            rs.getString("resolved_by") != null ? rs.getString("resolved_by") : "-"
                    });
                }
            }
        }
        return rows;
    }

    public static void main(String[] args) {
        generateAlertIfNotDuplicate(
                "192.168.99.99",
                "UNAUTHORIZED DEVICE",
                "Manual test alert from SecurityAlertManager"
        );
    }
}
